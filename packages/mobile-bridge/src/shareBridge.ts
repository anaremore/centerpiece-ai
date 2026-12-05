/**
 * Share Sheet bridge: what the iOS Share Extension or an Android `ACTION_SEND` intent hands the
 * app becomes one companion `share` item (or a `note` for bare text).
 *
 * Shared content comes from other apps and web pages, so it is treated as hostile: only absolute
 * `http:`/`https:` URLs are kept (`javascript:`, `file:`, `data:`, `intent:`, `content:` and the
 * rest refuse the whole share), credentials in URLs are removed, control characters are stripped,
 * and text is cut to the daemon's caps on code point boundaries. The `external_id` is derived from
 * the content and the share time, so a retried share is deduplicated by the daemon.
 */

import type { CompanionDomain, NoteItem, ShareItem } from "./wire.ts";
import {
  COMPANION_DOMAINS,
  MAX_TEXT_CHARS,
  MAX_TITLE_CHARS,
  cleanText,
  isEmittableTime,
  isValidExternalId,
  normalizeHttpUrl,
  sha256Hex,
  toEpochMs,
  toRfc3339,
} from "./wire.ts";

/** A share as the native extension or intent delivers it. */
export interface SharedContent {
  /** `NSExtensionItem` URL attachment or `Intent.EXTRA_STREAM`/`EXTRA_TEXT` link. */
  url?: string | null;
  /** `EXTRA_SUBJECT` / `EXTRA_TITLE`, or the page title. */
  title?: string | null;
  /** `EXTRA_TEXT` or the selected text. */
  text?: string | null;
  sharedAt: Date | number | string;
  /** A native id for this share, if the platform offers one; otherwise one is derived. */
  shareId?: string | null;
  /** Domain to file it under; the daemon defaults to `notes`. `public` is never sent. */
  domain?: CompanionDomain;
}

export type ShareRejection = "unsupported_url" | "empty" | "bad_time" | "bad_domain";

export type ShareResult =
  | { ok: true; item: ShareItem | NoteItem }
  | { ok: false; reason: ShareRejection };

/** Text that is a single URL and nothing else, as Android apps often share links. */
function lonelyUrl(text: string): string | null {
  const trimmed = text.trim();
  return /^[a-z][a-z0-9+.-]*:\S+$/i.test(trimmed) ? trimmed : null;
}

/** Maps a native share to a wire item, or says why it was refused. */
export async function mapShare(shared: SharedContent, now: number): Promise<ShareResult> {
  const at = toEpochMs(shared.sharedAt);
  if (!isEmittableTime(at, now)) return { ok: false, reason: "bad_time" };
  const capturedAt = toRfc3339(at);
  if (capturedAt === null) return { ok: false, reason: "bad_time" };
  if (shared.domain !== undefined && !(COMPANION_DOMAINS as readonly string[]).includes(shared.domain)) {
    return { ok: false, reason: "bad_domain" };
  }

  const title = cleanText(typeof shared.title === "string" ? shared.title.trim() : "", MAX_TITLE_CHARS, true).trim();
  let text = cleanText(typeof shared.text === "string" ? shared.text.trim() : "", MAX_TEXT_CHARS).trim();
  let rawUrl = typeof shared.url === "string" && shared.url.trim().length > 0 ? shared.url : null;
  if (rawUrl === null) {
    const inText = lonelyUrl(text);
    if (inText !== null) {
      rawUrl = inText;
      text = "";
    }
  }
  let url: string | null = null;
  if (rawUrl !== null) {
    url = normalizeHttpUrl(rawUrl);
    // A share whose link is not a web address is refused whole, not quietly turned into text.
    if (url === null) return { ok: false, reason: "unsupported_url" };
  }
  if (url === null && title.length === 0 && text.length === 0) return { ok: false, reason: "empty" };

  const native = typeof shared.shareId === "string" ? shared.shareId : "";
  const idPart =
    native.length > 0 && isValidExternalId(`share:${native}`) && native.length <= 100
      ? native
      : (await sha256Hex("share", native, url ?? "", title, text, capturedAt)).slice(0, 32);

  if (url === null && title.length === 0) {
    const note: NoteItem = { kind: "note", external_id: `note:${idPart}`, text, captured_at: capturedAt };
    if (shared.domain !== undefined) note.domain = shared.domain;
    return { ok: true, item: note };
  }
  const item: ShareItem = { kind: "share", external_id: `share:${idPart}`, captured_at: capturedAt };
  if (title.length > 0) item.title = title;
  if (text.length > 0) item.text = text;
  if (url !== null) item.url = url;
  if (shared.domain !== undefined) item.domain = shared.domain;
  return { ok: true, item };
}
