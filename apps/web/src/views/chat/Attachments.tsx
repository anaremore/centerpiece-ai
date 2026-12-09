import { FileText, Paperclip, X } from "lucide-react";
import { type DragEvent, useEffect, useRef, useState, useSyncExternalStore } from "react";
import {
  createAttachmentTray,
  createDragCounter,
  DROP_HINT,
  dragHasFiles,
  filesOf,
  formatSize,
  type PendingAttachment,
  splitAttachmentBadges,
} from "../../attachments";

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
        accept="image/png,image/jpeg,image/webp,application/pdf,.pdf,text/*,.md,.csv,.tsv,.json,.jsonl,.ndjson,application/x-ndjson,application/jsonl,application/jsonlines,.txt,.wav,audio/wav"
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
