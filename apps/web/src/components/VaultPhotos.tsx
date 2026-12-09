/**
 * The `vault_photos` card (Issue #114, ADR-067): responsive `@container` bento grid of imported
 * encrypted vault photo thumbnails with a native `<dialog>` lightbox.
 *
 * Privacy and safety rules:
 * - An `<img>` only ever displays a `blob:` URL made from bytes served by the daemon's own
 *   authenticated `GET /api/v1/media/vault-photo/:id` (`fetchVaultPhotoBlob`). Zero external URLs.
 * - Every text field (`filename`, `camera`, date) is untrusted plain text rendered as React text
 *   nodes; zero raw HTML injection.
 * - Object URLs are revoked via `URL.revokeObjectURL`, and in-flight requests aborted, on unmount
 *   or when the photo IDs change.
 */
import { ChevronLeft, ChevronRight, ImageOff, X } from "lucide-react";
import { type ReactNode, useCallback, useEffect, useId, useRef, useState } from "react";
import { fetchVaultPhotoBlob, type ResponseCard } from "../api";
import { formatDate } from "../labels";
import {
  bentoLayout,
  isBlobUrl,
  localDay,
  stepIndex,
  type VaultPhotoView,
  vaultPhotoItems,
} from "./cardModel";

type MediaState = { state: "loading" } | { state: "ready"; url: string } | { state: "missing" };

function useVaultPhotoUrls(ids: readonly string[]): {
  media: Record<string, MediaState>;
  markMissing: (id: string) => void;
} {
  const key = ids.join(",");
  const [media, setMedia] = useState<Record<string, MediaState>>({});
  const markMissing = useCallback((id: string) => {
    setMedia((current) => ({ ...current, [id]: { state: "missing" } }));
  }, []);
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
      fetchVaultPhotoBlob(id, controller.signal).then(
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
  return { media, markMissing };
}

function blobOf(state: MediaState | undefined): string | null {
  return state?.state === "ready" && isBlobUrl(state.url) ? state.url : null;
}

function photoDateLabel(takenAt: string): string {
  if (!takenAt) return "";
  const parsed = Date.parse(takenAt);
  if (!Number.isNaN(parsed)) return formatDate(takenAt);
  return localDay(takenAt) ?? takenAt;
}

function MissingPhoto({ item, large = false }: { item: VaultPhotoView; large?: boolean }) {
  const day = localDay(item.takenAt);
  return (
    <div className="flex size-full min-h-0 flex-col justify-end gap-1 bg-raised p-2.5 text-left">
      <ImageOff aria-hidden className="size-4 shrink-0 text-muted" />
      <p className={`line-clamp-2 font-medium text-pretty ${large ? "text-base" : "text-xs"}`}>
        {item.filename}
      </p>
      <p className="truncate text-xs text-muted">
        {[day, "Thumbnail unavailable"].filter(Boolean).join(" · ")}
      </p>
    </div>
  );
}

function PhotoTile({
  item,
  media,
  overflow,
  className,
  onOpen,
  onMissing,
}: {
  item: VaultPhotoView;
  media: MediaState | undefined;
  overflow: number;
  className: string;
  onOpen: () => void;
  onMissing: () => void;
}) {
  const url = blobOf(media);
  const frame = `relative min-h-0 min-w-0 overflow-hidden rounded-lg ring-1 ring-line ring-inset ${className}`;
  if (media?.state === "missing") {
    return (
      <div className={frame}>
        <MissingPhoto item={item} />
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
      aria-label={overflow > 0 ? `Open ${item.filename} and ${overflow} more` : `Open ${item.filename}`}
      className={`${frame} group bg-raised focus-visible:outline-2 focus-visible:outline-offset-2`}
    >
      {url ? (
        <img
          src={url}
          alt={item.filename}
          draggable={false}
          decoding="async"
          onError={onMissing}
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

export function VaultPhotosBody({
  card,
}: {
  card: Extract<ResponseCard, { kind: "vault_photos" }>;
}) {
  const items = vaultPhotoItems(card);
  const { media, markMissing } = useVaultPhotoUrls(items.map((item) => item.id));
  const [open, setOpen] = useState<number | null>(null);
  const layout = bentoLayout(items.length);

  const grid =
    layout.shape === "single"
      ? "grid-cols-1 aspect-[16/10]"
      : layout.shape === "pair"
        ? "grid-cols-2 aspect-[2/1]"
        : "grid-cols-[2fr_1fr] grid-rows-2 aspect-[16/10] @[520px]:aspect-[2/1]";
  const tileClass = (index: number) =>
    layout.shape === "trio" && index === 0 ? "row-span-2" : "";

  const first = items[0];
  const captionParts =
    items.length === 1 && first
      ? [first.filename, localDay(first.takenAt), first.camera].filter(Boolean)
      : [
          `${items.length} photo${items.length === 1 ? "" : "s"}`,
          typeof card.total_stored === "number" && card.total_stored > items.length
            ? `of ${card.total_stored} imported`
            : null,
        ].filter(Boolean);

  return (
    <div className="flex flex-col gap-2">
      {layout.tiles > 0 && (
        <div className={`grid w-full gap-1.5 ${grid}`}>
          {items.slice(0, layout.tiles).map((item, index) => (
            <PhotoTile
              key={item.id}
              item={item}
              media={media[item.id]}
              overflow={index === layout.tiles - 1 ? layout.overflow : 0}
              className={tileClass(index)}
              onOpen={() => setOpen(index)}
              onMissing={() => markMissing(item.id)}
            />
          ))}
        </div>
      )}
      {captionParts.length > 0 && (
        <p className="truncate text-xs text-muted">{captionParts.join(" · ")}</p>
      )}
      {open !== null && items.length > 0 && (
        <VaultPhotoLightbox
          items={items}
          media={media}
          index={Math.min(open, items.length - 1)}
          onIndex={setOpen}
          onMissing={markMissing}
          onClose={() => setOpen(null)}
        />
      )}
    </div>
  );
}

function VaultPhotoLightbox({
  items,
  media,
  index,
  onIndex,
  onMissing,
  onClose,
}: {
  items: VaultPhotoView[];
  media: Record<string, MediaState>;
  index: number;
  onIndex: (index: number) => void;
  onMissing: (id: string) => void;
  onClose: () => void;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const pressedBackdrop = useRef(false);
  const titleId = useId();
  const item = items[index]!;
  const url = blobOf(media[item.id]);
  const many = items.length > 1;
  const dateText = photoDateLabel(item.takenAt);
  const metaParts = [
    dateText,
    item.camera,
    `${item.width} × ${item.height}`,
    many ? `${index + 1} of ${items.length}` : null,
  ].filter(Boolean);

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
        <div className="relative grid min-h-0 flex-1 place-items-center overflow-hidden bg-black/90">
          {url ? (
            <img
              src={url}
              alt={item.filename}
              draggable={false}
              onError={() => onMissing(item.id)}
              className="max-h-[70dvh] w-auto max-w-full object-contain"
            />
          ) : media[item.id]?.state === "missing" ? (
            <div className="aspect-[4/3] w-full text-text">
              <MissingPhoto item={item} large />
            </div>
          ) : (
            <span aria-hidden className="block aspect-[4/3] w-full animate-pulse bg-raised" />
          )}
          {many && (
            <>
              <NavButton
                label="Previous photo"
                className="left-2"
                onClick={() => onIndex(stepIndex(index, -1, items.length))}
              >
                <ChevronLeft aria-hidden className="size-5" />
              </NavButton>
              <NavButton
                label="Next photo"
                className="right-2"
                onClick={() => onIndex(stepIndex(index, 1, items.length))}
              >
                <ChevronRight aria-hidden className="size-5" />
              </NavButton>
            </>
          )}
        </div>
        <div className="flex items-start gap-3 px-4 py-3">
          <div className="flex min-w-0 flex-1 flex-col gap-0.5">
            <h2 id={titleId} className="line-clamp-2 font-medium text-pretty">
              {item.filename}
            </h2>
            {metaParts.length > 0 && (
              <p className="text-xs text-muted tabular-nums">{metaParts.join(" · ")}</p>
            )}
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

function NavButton({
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
