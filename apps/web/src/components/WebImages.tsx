/**
 * The `web_images` card (Issue #39b): a small bento collage of images found on the web, with a
 * lightbox.
 *
 * Privacy and safety rules, enforced here and by `cards.test.ts`:
 * - An `<img>` only ever shows a `blob:` URL made from bytes the daemon itself served
 *   (`fetchMediaBlob` → `GET /media/image/:id`), so the page never requests a third-party image.
 *   The card carries no image URL at all.
 * - A link only ever opens a URL that passed `safeHttpsUrl` (`https://` only, no credentials,
 *   no whitespace or controls), in a new tab with `rel="noopener noreferrer"`.
 * - Every text field is untrusted plain text, rendered as React text nodes.
 * - Object URLs are revoked, and loads aborted, when the card unmounts or its images change.
 */
import { ChevronLeft, ChevronRight, ExternalLink, ImageOff, X } from "lucide-react";
import { type PointerEvent, type ReactNode, useEffect, useId, useRef, useState } from "react";
import { fetchMediaBlob, type ResponseCard } from "../api";
import { type SwipeAxis, swipeAxis, swipeOutcome, Velocity } from "./dragModel";
import {
  bentoLayout,
  isBlobUrl,
  providerLabel,
  safeHttpsUrl,
  stepIndex,
  type WebImageView,
  webImageItems,
  webLinks,
} from "./cardModel";

type MediaState = { state: "loading" } | { state: "ready"; url: string } | { state: "missing" };

/**
 * Loads each image id as a `blob:` URL. Every load has its own `AbortController`; on unmount or
 * when the ids change, loads in flight are aborted and every object URL made is revoked.
 */
function useMediaUrls(ids: readonly string[]): Record<string, MediaState> {
  const key = ids.join(",");
  const [media, setMedia] = useState<Record<string, MediaState>>({});
  useEffect(() => {
    const wanted = key ? key.split(",") : [];
    const controllers: AbortController[] = [];
    const made: string[] = [];
    let live = true;
    setMedia(Object.fromEntries(wanted.map((id) => [id, { state: "loading" } as MediaState])));
    for (const id of wanted) {
      const controller = new AbortController();
      controllers.push(controller);
      const settle = (next: MediaState) => {
        if (live) setMedia((current) => ({ ...current, [id]: next }));
      };
      fetchMediaBlob(id, controller.signal).then(
        (blob) => {
          if (!live || controller.signal.aborted) return;
          if (!blob) return settle({ state: "missing" });
          const url = URL.createObjectURL(blob);
          made.push(url);
          settle({ state: "ready", url });
        },
        () => settle({ state: "missing" }),
      );
    }
    return () => {
      live = false;
      for (const controller of controllers) controller.abort();
      for (const url of made) URL.revokeObjectURL(url);
    };
  }, [key]);
  return media;
}

/** The `blob:` URL of an image that loaded, or `null`: never anything else reaches `<img>`. */
function blobOf(state: MediaState | undefined): string | null {
  return state?.state === "ready" && isBlobUrl(state.url) ? state.url : null;
}

/** A link to a source page: only a URL that passed `safeHttpsUrl`, else plain text. */
function SourceLink({
  url,
  className = "",
  children,
}: {
  url: string;
  className?: string;
  children: ReactNode;
}) {
  const href = safeHttpsUrl(url);
  if (!href) return <span className={className}>{children}</span>;
  return (
    <a
      href={href}
      target="_blank"
      rel="noopener noreferrer"
      referrerPolicy="no-referrer"
      className={`underline-offset-2 hover:underline focus-visible:underline ${className}`}
    >
      {children}
    </a>
  );
}

/** What stands in for an image the daemon no longer holds: its title, host and source page. */
function MissingImage({ item, large = false }: { item: WebImageView; large?: boolean }) {
  return (
    <div className="flex size-full min-h-0 flex-col justify-end gap-1 bg-raised p-2.5 text-left">
      <ImageOff aria-hidden className="size-4 shrink-0 text-muted" />
      <p className={`line-clamp-3 font-medium text-pretty ${large ? "text-base" : "text-xs"}`}>
        {item.title}
      </p>
      <SourceLink url={item.url} className="truncate text-xs text-muted">
        {item.host}
      </SourceLink>
    </div>
  );
}

/** One collage tile: the image, a shimmer while it loads, or the typographic fallback. */
function Tile({
  item,
  media,
  overflow,
  className,
  onOpen,
}: {
  item: WebImageView;
  media: MediaState | undefined;
  overflow: number;
  className: string;
  onOpen: () => void;
}) {
  const url = blobOf(media);
  const frame = `relative min-h-0 min-w-0 overflow-hidden rounded-lg ring-1 ring-line ring-inset ${className}`;
  if (media?.state === "missing") {
    return (
      <div className={frame}>
        <MissingImage item={item} />
        {overflow > 0 && (
          <button
            type="button"
            onClick={onOpen}
            aria-label={`Open ${overflow} more`}
            className="absolute top-1.5 right-1.5 rounded-md bg-black/55 px-1.5 text-sm font-semibold text-white tabular-nums"
          >
            +{overflow}
          </button>
        )}
      </div>
    );
  }
  return (
    <button
      type="button"
      onClick={onOpen}
      aria-label={overflow > 0 ? `Open ${item.title} and ${overflow} more` : `Open ${item.title}`}
      className={`${frame} group bg-raised focus-visible:outline-2 focus-visible:outline-offset-2`}
    >
      {url ? (
        <img
          src={url}
          alt={item.alt || item.title}
          draggable={false}
          decoding="async"
          className="size-full object-cover transition-transform duration-300 group-hover:scale-[1.02] motion-reduce:transition-none"
        />
      ) : (
        <span aria-hidden className="block size-full animate-pulse bg-raised" />
      )}
      {overflow > 0 && (
        <span className="absolute inset-0 grid place-items-center bg-black/45 text-lg font-semibold text-white tabular-nums">
          +{overflow}
        </span>
      )}
    </button>
  );
}

/** The collage: one wide tile, two side by side, or one large and two stacked (`+N` on the last). */
export function WebImagesBody({ card }: { card: Extract<ResponseCard, { kind: "web_images" }> }) {
  const items = webImageItems(card);
  const links = webLinks(card);
  const media = useMediaUrls(items.map((item) => item.id));
  const [open, setOpen] = useState<number | null>(null);
  const layout = bentoLayout(items.length);
  const provider = providerLabel(card.provider);
  const hosts = [...new Set(items.map((item) => item.host))];

  const grid =
    layout.shape === "single"
      ? "grid-cols-1 aspect-[16/10]"
      : layout.shape === "pair"
        ? "grid-cols-2 aspect-[2/1]"
        : "grid-cols-[2fr_1fr] grid-rows-2 aspect-[16/10] @[520px]:aspect-[2/1]";
  const tileClass = (index: number) =>
    layout.shape === "trio" && index === 0 ? "row-span-2" : "";

  return (
    <div className="flex flex-col gap-2">
      {layout.tiles > 0 && (
        <div className={`grid w-full gap-1.5 ${grid}`}>
          {items.slice(0, layout.tiles).map((item, index) => (
            <Tile
              key={item.id}
              item={item}
              media={media[item.id]}
              overflow={index === layout.tiles - 1 ? layout.overflow : 0}
              className={tileClass(index)}
              onOpen={() => setOpen(index)}
            />
          ))}
        </div>
      )}
      {items.length > 0 && (
        <p className="truncate text-xs text-muted">
          {hosts.join(" · ")}
          {provider && ` · via ${provider}`}
        </p>
      )}
      {links.length > 0 && (
        <ul className="flex flex-col gap-0.5 text-xs">
          {links.map((link, index) => (
            <li key={index} className="flex min-w-0 items-baseline gap-2">
              <SourceLink url={link.url} className="min-w-0 truncate font-medium text-text">
                {link.title}
              </SourceLink>
              <span className="shrink-0 text-muted">{link.host}</span>
            </li>
          ))}
        </ul>
      )}
      {open !== null && items.length > 0 && (
        <Lightbox
          items={items}
          media={media}
          index={Math.min(open, items.length - 1)}
          provider={provider}
          onIndex={setOpen}
          onClose={() => setOpen(null)}
        />
      )}
    </div>
  );
}

/**
 * The full image on a native `<dialog>` (focus trap, inert page, Esc). ← and → step through the
 * images; a click on the backdrop closes it only when the press started there, as in `BottomSheet`.
 *
 * Issue #94: on a touchscreen the image swipes: left for the next, right for the previous, down to
 * close. The image follows the finger through `style.transform` alone, so a swipe never re-renders.
 */
function Lightbox({
  items,
  media,
  index,
  provider,
  onIndex,
  onClose,
}: {
  items: WebImageView[];
  media: Record<string, MediaState>;
  index: number;
  provider: string;
  onIndex: (index: number) => void;
  onClose: () => void;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const pressedBackdrop = useRef(false);
  const titleId = useId();
  const item = items[index]!;
  const url = blobOf(media[item.id]);
  const many = items.length > 1;
  const stage = useRef<HTMLDivElement>(null);
  const swipe = useRef<{ id: number; x: number; y: number; axis: SwipeAxis; velocity: Velocity }>(undefined);

  const place = (transform: string, opacity: string, animate: boolean) => {
    const element = stage.current;
    if (!element) return;
    element.style.transition = animate ? "transform 200ms cubic-bezier(0.2, 0.8, 0.2, 1), opacity 200ms" : "none";
    element.style.transform = transform;
    element.style.opacity = opacity;
  };
  const onSwipeDown = (event: PointerEvent<HTMLDivElement>) => {
    if (event.pointerType === "mouse") return; // A mouse has the arrows, ← → and Esc.
    if (!event.isPrimary) {
      swipe.current = undefined;
      place("", "", true);
      return;
    }
    if ((event.target as Element).closest("button,a")) return;
    event.currentTarget.setPointerCapture?.(event.pointerId);
    const velocity = new Velocity();
    velocity.add({ x: event.clientX, y: event.clientY, t: event.timeStamp });
    swipe.current = { id: event.pointerId, x: event.clientX, y: event.clientY, axis: "pending", velocity };
  };
  const onSwipeMove = (event: PointerEvent<HTMLDivElement>) => {
    const current = swipe.current;
    if (!current || current.id !== event.pointerId) return;
    const dx = event.clientX - current.x;
    const dy = event.clientY - current.y;
    current.velocity.add({ x: event.clientX, y: event.clientY, t: event.timeStamp });
    if (current.axis === "pending") current.axis = swipeAxis(dx, dy);
    if (current.axis === "x") place(`translateX(${many ? dx : dx * 0.25}px)`, "", false);
    else if (current.axis === "y") {
      const down = Math.max(0, dy);
      place(`translateY(${down}px)`, String(Math.max(0.4, 1 - down / 400)), false);
    }
  };
  const onSwipeEnd = (event: PointerEvent<HTMLDivElement>, cancelled: boolean) => {
    const current = swipe.current;
    if (!current || current.id !== event.pointerId) return;
    swipe.current = undefined;
    const { vx, vy } = current.velocity.at(event.timeStamp);
    const outcome = cancelled
      ? "none"
      : swipeOutcome({
          axis: current.axis,
          dx: event.clientX - current.x,
          dy: event.clientY - current.y,
          vx,
          vy,
          many,
        });
    if (outcome === "close") return onClose();
    if (outcome === "none") return place("", "", current.axis !== "pending");
    place("", "", false);
    onIndex(stepIndex(index, outcome === "next" ? 1 : -1, items.length));
  };

  useEffect(() => {
    const element = dialog.current;
    if (element && !element.open) element.showModal();
    return () => element?.close();
  }, []);

  return (
    <dialog
      ref={dialog}
      aria-labelledby={titleId}
      onClose={onClose}
      onKeyDown={(event) => {
        if (!many) return;
        if (event.key === "ArrowLeft") {
          event.preventDefault();
          onIndex(stepIndex(index, -1, items.length));
        } else if (event.key === "ArrowRight") {
          event.preventDefault();
          onIndex(stepIndex(index, 1, items.length));
        }
      }}
      onPointerDown={(event) => {
        pressedBackdrop.current = event.target === event.currentTarget;
      }}
      onClick={(event) => {
        const onBackdrop = pressedBackdrop.current && event.target === event.currentTarget;
        pressedBackdrop.current = false;
        if (onBackdrop) onClose();
      }}
      className="m-auto w-[calc(100%-1.5rem)] max-w-3xl overflow-hidden rounded-2xl border border-line-strong bg-panel p-0 text-text shadow-2xl backdrop:bg-black/70 backdrop:backdrop-blur-[2px]"
    >
      <div className="flex max-h-[calc(100dvh-2rem)] flex-col">
        <div
          className="relative grid min-h-0 flex-1 touch-pinch-zoom place-items-center overflow-hidden bg-black/90"
          onPointerDown={onSwipeDown}
          onPointerMove={onSwipeMove}
          onPointerUp={(event) => onSwipeEnd(event, false)}
          onPointerCancel={(event) => onSwipeEnd(event, true)}
        >
          <div ref={stage} className="grid w-full place-items-center">
            {url ? (
              <img
                src={url}
                alt={item.alt || item.title}
                draggable={false}
                className="max-h-[70dvh] w-auto max-w-full object-contain"
              />
            ) : media[item.id]?.state === "missing" ? (
              <div className="aspect-[4/3] w-full text-text">
                <MissingImage item={item} large />
              </div>
            ) : (
              <span
                aria-hidden
                className="block aspect-[4/3] w-full animate-pulse bg-raised"
              />
            )}
          </div>
          {many && (
            <>
              <LightboxButton
                label="Previous image"
                className="left-2"
                onClick={() => onIndex(stepIndex(index, -1, items.length))}
              >
                <ChevronLeft aria-hidden className="size-5" />
              </LightboxButton>
              <LightboxButton
                label="Next image"
                className="right-2"
                onClick={() => onIndex(stepIndex(index, 1, items.length))}
              >
                <ChevronRight aria-hidden className="size-5" />
              </LightboxButton>
            </>
          )}
        </div>
        <div className="flex items-start gap-3 px-4 py-3">
          <div className="flex min-w-0 flex-1 flex-col gap-0.5">
            <h2 id={titleId} className="line-clamp-2 font-medium text-pretty">
              {item.title}
            </h2>
            <p className="text-xs text-muted">
              {item.host}
              {provider && ` · via ${provider}`}
              {many && ` · ${index + 1} of ${items.length}`}
            </p>
            <p className="text-xs text-muted">License and credit are on the source page.</p>
            <SourceLink url={item.url} className="mt-1 inline-flex items-center gap-1 text-xs font-medium">
              View source <ExternalLink aria-hidden className="size-3" />
            </SourceLink>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close"
            className="-mr-1 grid size-9 shrink-0 place-items-center rounded-lg text-muted hover:bg-raised hover:text-text"
          >
            <X aria-hidden className="size-4" />
          </button>
        </div>
      </div>
    </dialog>
  );
}

function LightboxButton({
  label,
  className,
  onClick,
  children,
}: {
  label: string;
  className: string;
  onClick: () => void;
  children: ReactNode;
}) {
  return (
    <button
      type="button"
      aria-label={label}
      onClick={onClick}
      className={`absolute top-1/2 grid size-10 -translate-y-1/2 place-items-center rounded-full bg-black/50 text-white hover:bg-black/70 ${className}`}
    >
      {children}
    </button>
  );
}
