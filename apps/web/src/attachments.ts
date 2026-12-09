/**
 * Issue #45: files attached to a chat turn by drag-and-drop, `Ctrl+V` / `Cmd+V` paste or the
 * paperclip button. Pure logic, so it is tested without a DOM.
 *
 * The daemon decides everything that matters (it sniffs magic bytes, caps sizes, reads a PDF's
 * text on this machine (Issue #77) and keeps every turn with a file on this machine); the checks
 * here only give a fast, plain-English answer before any bytes are read. `.wav` voice memos are
 * not attachments: they are transcribed in RAM and the words go into the draft.
 */
import type { Domain } from "./api.ts";

/** `core_types::MAX_ATTACHMENTS_PER_TURN`. */
export const MAX_ATTACHMENTS = 4;
/** `core_types::MAX_IMAGE_ATTACHMENT_BYTES`. */
export const MAX_IMAGE_BYTES = 4 * 1024 * 1024;
/** `core_types::MAX_TEXT_ATTACHMENT_BYTES`. */
export const MAX_TEXT_BYTES = 256 * 1024;
/** `core_types::MAX_TABULAR_ATTACHMENT_BYTES` (Issue #105). */
export const MAX_TABULAR_BYTES = 8 * 1024 * 1024;
/** `core_types::MAX_PDF_ATTACHMENT_BYTES` (Issue #77). */
export const MAX_PDF_BYTES = 8 * 1024 * 1024;
/** `core_types::MAX_TOTAL_ATTACHMENT_BYTES`. */
export const MAX_TOTAL_BYTES = 8 * 1024 * 1024;
/** `MAX_VOICE_MEMO_BYTES` of the transcription route. */
export const MAX_WAV_BYTES = 2 * 1024 * 1024;

/** `core_types::ATTACHMENT_ONLY_PROMPT`: what the daemon stores when only files were sent. */
export const ATTACHMENT_ONLY_PROMPT = "Please look at the attached file(s).";

/** What the overlay says while files are dragged over the chat. */
export const DROP_HINT = "Drop images, PDFs, text files, or .wav memos — stays local";

export type AttachmentKind = "image" | "text" | "pdf";

/** What a picked, dropped or pasted file is, from its type and name. */
export type FileRoute =
  | { route: "attach"; kind: AttachmentKind; mime: string }
  | { route: "wav" }
  | { route: "reject"; reason: string };

/** One attached file waiting in the composer. */
export interface PendingAttachment {
  id: string;
  file: File;
  name: string;
  kind: AttachmentKind;
  /** The type sent to the daemon (a hint; the daemon trusts only the bytes). */
  mime: string;
  size: number;
  /** An object URL for an image's thumbnail, revoked on remove, send and unmount. */
  previewUrl?: string;
}

/** As `POST /chat` takes it (`attachments[]`). */
export interface ChatAttachmentInput {
  name: string;
  mime_type: string;
  data_base64: string;
}

/** The structural parts of a `File` this module reads. */
export interface FileLike {
  name: string;
  type: string;
  size: number;
}

const IMAGE_TYPES: Record<string, string> = {
  "image/png": "image/png",
  "image/jpeg": "image/jpeg",
  "image/jpg": "image/jpeg",
  "image/webp": "image/webp",
};
const IMAGE_EXTENSIONS: Record<string, string> = {
  png: "image/png",
  jpg: "image/jpeg",
  jpeg: "image/jpeg",
  webp: "image/webp",
};
const TEXT_TYPES: Record<string, string> = {
  "text/plain": "text/plain",
  "text/markdown": "text/markdown",
  "text/x-markdown": "text/markdown",
  "text/csv": "text/csv",
  "text/tab-separated-values": "text/tab-separated-values",
  "application/json": "application/json",
  "application/x-ndjson": "application/x-ndjson",
  "application/ndjson": "application/x-ndjson",
  "application/jsonl": "application/x-ndjson",
  "application/jsonlines": "application/x-ndjson",
  "text/jsonl": "application/x-ndjson",
  "text/x-ndjson": "application/x-ndjson",
};
/** Extensions sent as text. Browsers often give such files an empty or odd type. */
const TEXT_EXTENSIONS: Record<string, string> = {
  txt: "text/plain",
  log: "text/plain",
  md: "text/markdown",
  markdown: "text/markdown",
  csv: "text/csv",
  tsv: "text/tab-separated-values",
  json: "application/json",
  jsonl: "application/x-ndjson",
  ndjson: "application/x-ndjson",
  yaml: "text/plain",
  yml: "text/plain",
  toml: "text/plain",
  xml: "text/plain",
  html: "text/plain",
  css: "text/plain",
  js: "text/plain",
  ts: "text/plain",
  tsx: "text/plain",
  jsx: "text/plain",
  py: "text/plain",
  rs: "text/plain",
  go: "text/plain",
  java: "text/plain",
  c: "text/plain",
  h: "text/plain",
  cpp: "text/plain",
  sh: "text/plain",
  sql: "text/plain",
  ini: "text/plain",
};
const TABULAR_MIMES = new Set(["text/csv", "text/tab-separated-values", "application/x-ndjson"]);
const TABULAR_EXTENSIONS = new Set(["csv", "tsv", "jsonl", "ndjson"]);
const PDF_TYPES = new Set(["application/pdf", "application/x-pdf"]);
const WAV_TYPES = new Set(["audio/wav", "audio/x-wav", "audio/wave", "audio/vnd.wave"]);

function extension(name: string): string {
  const dot = name.lastIndexOf(".");
  return dot < 0 ? "" : name.slice(dot + 1).toLowerCase();
}

/** `999 B`, `42 KiB`, `3.4 MiB`, as the daemon writes it in a badge. */
export function formatSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${Math.ceil(bytes / 1024)} KiB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MiB`;
}

/** Decides where a file goes. A type the browser gives wins over the extension. */
export function routeFile(file: FileLike): FileRoute {
  const type = (file.type.split(";")[0] ?? "").trim().toLowerCase();
  const ext = extension(file.name);
  if (WAV_TYPES.has(type) || ext === "wav") {
    return file.size > MAX_WAV_BYTES
      ? { route: "reject", reason: `${file.name}: voice memos can be at most 2 MiB.` }
      : { route: "wav" };
  }
  // Issue #77: the daemon reads a PDF's text locally; a scan or a password-protected PDF is
  // refused by it with a plain-English reason.
  if (
    PDF_TYPES.has(type) ||
    (ext === "pdf" && (!type || type === "application/octet-stream"))
  ) {
    return file.size > MAX_PDF_BYTES
      ? { route: "reject", reason: `${file.name}: PDFs can be at most 8 MiB.` }
      : { route: "attach", kind: "pdf", mime: "application/pdf" };
  }
  const image = IMAGE_TYPES[type] ?? (type ? undefined : IMAGE_EXTENSIONS[ext]);
  if (image) {
    return file.size > MAX_IMAGE_BYTES
      ? { route: "reject", reason: `${file.name}: images can be at most 4 MiB.` }
      : { route: "attach", kind: "image", mime: image };
  }
  const text =
    TEXT_TYPES[type] ??
    (!type || type.startsWith("text/") || type === "application/octet-stream"
      ? TEXT_EXTENSIONS[ext]
      : undefined) ??
    (type.startsWith("text/") ? "text/plain" : undefined);
  if (text) {
    const isTabular = TABULAR_MIMES.has(text) || TABULAR_EXTENSIONS.has(ext);
    const maxBytes = isTabular ? MAX_TABULAR_BYTES : MAX_TEXT_BYTES;
    if (file.size > maxBytes) {
      return {
        route: "reject",
        reason: isTabular
          ? `${file.name}: tabular files (CSV, TSV, JSONL) can be at most 8 MiB.`
          : `${file.name}: text files can be at most 256 KiB.`,
      };
    }
    return { route: "attach", kind: "text", mime: text };
  }
  return {
    route: "reject",
    reason: `${file.name || "This file"}: only images (PNG, JPEG, WebP), PDFs, text files (text, Markdown, CSV, JSON) and .wav memos can be added.`,
  };
}

/** Files of a paste or drop, sorted into attachments, `.wav` memos and refusals. */
export function sortFiles(files: readonly File[]): {
  attach: { file: File; kind: AttachmentKind; mime: string }[];
  wav: File[];
  rejected: string[];
} {
  const out = {
    attach: [] as { file: File; kind: AttachmentKind; mime: string }[],
    wav: [] as File[],
    rejected: [] as string[],
  };
  for (const file of files) {
    const routed = routeFile(file);
    if (routed.route === "attach") out.attach.push({ file, kind: routed.kind, mime: routed.mime });
    else if (routed.route === "wav") out.wav.push(file);
    else out.rejected.push(routed.reason);
  }
  return out;
}

/** The files a clipboard or drop carries, from `files` or else from its `file` items. */
export function filesOf(data: {
  files?: ArrayLike<File> | null;
  items?: ArrayLike<{ kind: string; getAsFile(): File | null }> | null;
} | null): File[] {
  if (!data) return [];
  const listed = data.files ? Array.from(data.files) : [];
  if (listed.length > 0) return listed;
  const out: File[] = [];
  for (const item of data.items ? Array.from(data.items) : []) {
    if (item.kind !== "file") continue;
    const file = item.getAsFile();
    if (file) out.push(file);
  }
  return out;
}

/**
 * The files a paste should attach. Copying from an office app or a web page often carries text and
 * a picture of it: then the text is pasted as usual and nothing is attached.
 */
export function pastedFiles(data: {
  files?: ArrayLike<File> | null;
  items?: ArrayLike<{ kind: string; getAsFile(): File | null }> | null;
  getData?(type: string): string;
} | null): File[] {
  if (!data || (data.getData?.("text/plain") ?? "").trim()) return [];
  return filesOf(data);
}

/** Whether a drag carries files (not text or a link dragged from the page). */
export function dragHasFiles(types: readonly string[] | ArrayLike<string> | undefined): boolean {
  return Boolean(types && Array.from(types).includes("Files"));
}

/**
 * Counts nested `dragenter` / `dragleave` pairs, so moving over a child of the drop zone does not
 * make the overlay flicker. `enter` / `leave` return whether the overlay should show.
 */
export function createDragCounter() {
  let depth = 0;
  return {
    enter(): boolean {
      depth += 1;
      return true;
    },
    leave(): boolean {
      depth = Math.max(0, depth - 1);
      return depth > 0;
    },
    reset(): false {
      depth = 0;
      return false;
    },
    get depth() {
      return depth;
    },
  };
}

/** The domains the composer's files add to the next turn: they keep it on this machine. */
export function attachmentDomains(list: readonly { kind: AttachmentKind }[]): Domain[] {
  const out: Domain[] = [];
  if (list.some((a) => a.kind === "image")) out.push("vision");
  if (list.some((a) => a.kind === "text" || a.kind === "pdf")) out.push("notes");
  return out;
}

/** The name of a pasted file that has none. */
const PASTED_NAMES: Record<AttachmentKind, string> = {
  image: "pasted-image.png",
  text: "pasted.txt",
  pdf: "pasted.pdf",
};

export interface TrayDeps {
  createUrl: (blob: Blob) => string;
  revokeUrl: (url: string) => void;
  newId?: () => string;
}

export interface TrayAddResult {
  added: PendingAttachment[];
  rejected: string[];
}

/**
 * The composer's attachment chips. Every object URL it creates is revoked when its chip is removed,
 * when the tray is cleared (send, new chat) and on `dispose` (unmount). A `useSyncExternalStore`
 * source.
 */
export function createAttachmentTray(deps: TrayDeps) {
  let items: readonly PendingAttachment[] = [];
  const listeners = new Set<() => void>();
  let counter = 0;
  const newId = deps.newId ?? (() => `att-${Date.now().toString(36)}-${(counter += 1)}`);
  const emit = () => {
    for (const listener of listeners) listener();
  };
  const revoke = (item: PendingAttachment) => {
    if (item.previewUrl) deps.revokeUrl(item.previewUrl);
  };

  return {
    subscribe(listener: () => void) {
      listeners.add(listener);
      return () => listeners.delete(listener);
    },
    getSnapshot: () => items,
    /** Adds what fits; says why the rest was refused. */
    add(files: readonly { file: File; kind: AttachmentKind; mime: string }[]): TrayAddResult {
      const added: PendingAttachment[] = [];
      const rejected: string[] = [];
      let total = items.reduce((sum, item) => sum + item.size, 0);
      for (const { file, kind, mime } of files) {
        if (items.length + added.length >= MAX_ATTACHMENTS) {
          rejected.push(`${file.name}: at most ${MAX_ATTACHMENTS} files per message.`);
          continue;
        }
        if (total + file.size > MAX_TOTAL_BYTES) {
          rejected.push(`${file.name}: the files of one message can be at most 8 MiB together.`);
          continue;
        }
        total += file.size;
        added.push({
          id: newId(),
          file,
          name: file.name || PASTED_NAMES[kind],
          kind,
          mime,
          size: file.size,
          previewUrl: kind === "image" ? deps.createUrl(file) : undefined,
        });
      }
      if (added.length > 0) {
        items = [...items, ...added];
        emit();
      }
      return { added, rejected };
    },
    remove(id: string) {
      const item = items.find((other) => other.id === id);
      if (!item) return;
      revoke(item);
      items = items.filter((other) => other.id !== id);
      emit();
    },
    /** Empties the tray and revokes every preview. Returns what it held (for sending). */
    clear(): readonly PendingAttachment[] {
      const held = items;
      if (held.length === 0) return held;
      for (const item of held) revoke(item);
      items = [];
      emit();
      return held;
    },
    dispose() {
      for (const item of items) revoke(item);
      items = [];
      listeners.clear();
    },
  };
}

export type AttachmentTray = ReturnType<typeof createAttachmentTray>;

/** Standard padded base64 of `bytes`, in chunks so large files do not overflow the call stack. */
export function toBase64(bytes: Uint8Array): string {
  let binary = "";
  const step = 0x8000;
  for (let at = 0; at < bytes.length; at += step) {
    binary += String.fromCharCode(...bytes.subarray(at, at + step));
  }
  return btoa(binary);
}

/** Reads the tray's files into `POST /chat` attachments. Each file's bytes are zeroed once encoded. */
export async function encodeAttachments(
  list: readonly PendingAttachment[],
): Promise<ChatAttachmentInput[]> {
  const out: ChatAttachmentInput[] = [];
  for (const item of list) {
    const bytes = new Uint8Array(await item.file.arrayBuffer());
    try {
      out.push({ name: item.name, mime_type: item.mime, data_base64: toBase64(bytes) });
    } finally {
      bytes.fill(0);
    }
  }
  return out;
}

/** A badge line the daemon stores in place of a file: `[Attached: a.png (image/png, 42 KiB)]`. */
export interface StoredBadge {
  name: string;
  mime: string;
  size: string;
}

const BADGE = /^\[Attached: (.+) \(([a-z]+\/[a-z0-9.+-]+), ([0-9.]+ (?:B|KiB|MiB))\)\]$/;

/**
 * Splits a stored user message into what was typed and the attachment badges the daemon appended
 * (trailing lines only), so history shows chips instead of bracketed text.
 */
export function splitAttachmentBadges(content: string): { text: string; badges: StoredBadge[] } {
  const lines = content.split("\n");
  const badges: StoredBadge[] = [];
  for (let last = lines.at(-1); last !== undefined; last = lines.at(-1)) {
    const [, name, mime, size] = BADGE.exec(last) ?? [];
    if (!name || !mime || !size) break;
    badges.unshift({ name, mime, size });
    lines.pop();
  }
  if (badges.length === 0) return { text: content, badges };
  return { text: lines.join("\n").trimEnd(), badges };
}
