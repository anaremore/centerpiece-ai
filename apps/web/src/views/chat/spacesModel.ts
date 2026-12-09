/**
 * Issue #107 (`ADR-072`): pure TypeScript model for taint-scoped Spaces.
 * No React or DOM imports so `node --test` can verify every invariant directly.
 */
import type { Domain, PrivacyPolicy, Space } from "../../api.ts";

export const MAX_SPACE_NAME_CHARS = 80;
export const MAX_SPACE_BRIEF_CHARS = 400;
export const MAX_SPACE_PINNED_SOURCES = 16;

export const SPACE_DELETE_COPY = "Deleting this Space keeps all its chats intact.";

const DEFAULT_LOCAL_DOMAINS: ReadonlySet<Domain> = new Set([
  "audio",
  "health",
  "finance",
  "activity",
  "vision",
  "smart_home",
]);

/** Unicode scalar count (matches Rust `str::chars().count()`). */
export function charCount(text: string): number {
  return Array.from(text).length;
}

/** Whether turns inside `space` stay strictly on this device under `policy`. */
export function isSpaceLocalOnly(
  space: Pick<Space, "domain" | "local_only_floor">,
  policy?: PrivacyPolicy,
): boolean {
  if (space.local_only_floor) return true;
  if (policy) return policy.domain_policies[space.domain] === "local_only";
  return DEFAULT_LOCAL_DOMAINS.has(space.domain);
}

/** Filters threads to `selectedSpaceId`, or returns all threads when `undefined` ("All chats"). */
export function filterThreadsBySpace<T extends { space_id?: string | null }>(
  threads: readonly T[],
  selectedSpaceId?: string,
): T[] {
  if (!selectedSpaceId) return [...threads];
  return threads.filter((thread) => thread.space_id === selectedSpaceId);
}

/** Live character counter for the Zone 3 project brief (`<= 400` chars). */
export function briefCounter(brief: string): { count: number; max: number; over: boolean } {
  const count = charCount(brief.replaceAll("\r\n", "\n").trim());
  return { count, max: MAX_SPACE_BRIEF_CHARS, over: count > MAX_SPACE_BRIEF_CHARS };
}

/** Client-side pre-flight validation matching `core-types::space`. Returns error message or `undefined`. */
export function validateSpaceDraft(draft: {
  name: string;
  brief: string;
  pinnedSources: readonly string[];
}): string | undefined {
  const name = draft.name.trim();
  if (!name) return "Give this Space a name.";
  if (charCount(name) > MAX_SPACE_NAME_CHARS) {
    return `Name must be at most ${MAX_SPACE_NAME_CHARS} characters.`;
  }
  if (/[\p{Cc}]/u.test(name)) {
    return "Name cannot contain control characters.";
  }
  if (briefCounter(draft.brief).over) {
    return `Brief must be at most ${MAX_SPACE_BRIEF_CHARS} characters.`;
  }
  if (draft.pinnedSources.length > MAX_SPACE_PINNED_SOURCES) {
    return `Pin at most ${MAX_SPACE_PINNED_SOURCES} sources.`;
  }
  return undefined;
}

/** Toggles a pinned source slug on or off, respecting `MAX_SPACE_PINNED_SOURCES`. */
export function togglePinnedSource(current: readonly string[], slug: string): string[] {
  if (current.includes(slug)) {
    return current.filter((item) => item !== slug);
  }
  if (current.length >= MAX_SPACE_PINNED_SOURCES) {
    return [...current];
  }
  return [...current, slug];
}

/** Human-friendly label for a validated source slug (`drop_folder:taxes` -> `Folder: taxes`). */
export function sourceSlugLabel(slug: string): string {
  if (slug.startsWith("drop_folder:")) return `Folder: ${slug.slice("drop_folder:".length)}`;
  if (slug.startsWith("local_repo:")) return `Repo: ${slug.slice("local_repo:".length)}`;
  return slug;
}

/** Merges server-discovered available sources with any already pinned on the Space being edited. */
export function selectableSources(
  availableSources: readonly string[],
  existingPinned: readonly string[],
): string[] {
  const set = new Set<string>(availableSources);
  for (const slug of existingPinned) set.add(slug);
  return Array.from(set).sort((a, b) => a.localeCompare(b));
}
