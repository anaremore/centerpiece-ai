// Pure logic behind the memory list of Tasks & Memory (Issue #65). No React, so `node --test` can
// check it. Imported only by the lazy TasksMemory chunk.

/** `source_refs` prefix of the daemon's own chat digests (`core_heartbeat::THREAD_DISTILL_REF_PREFIX`). */
export const CHAT_DIGEST_REF_PREFIX = "thread_distill";

/** Where a memory came from, in one word or two. */
export type MemoryProvenance = "Chat digest" | "Contact" | "Consolidated" | "Imported" | "Note";

/**
 * A memory's provenance from its `source_refs`: a chat digest (`thread_distill:`), a contact
 * (`…:people/…` from Google Contacts), consolidated from captures (`raw_capture:`), imported by a
 * connector (any other source), or a note the user saved (no source, or `personal:remember_note`).
 */
export function memoryProvenance(sourceRefs: readonly string[] | undefined): MemoryProvenance {
  const refs = (sourceRefs ?? []).filter((ref) => typeof ref === "string" && ref.length > 0);
  if (refs.some((ref) => ref.startsWith(CHAT_DIGEST_REF_PREFIX))) return "Chat digest";
  if (refs.some((ref) => ref.includes(":people/"))) return "Contact";
  if (refs.some((ref) => ref.startsWith("raw_capture:"))) return "Consolidated";
  if (refs.length === 0 || refs.every((ref) => ref === "personal:remember_note")) return "Note";
  return "Imported";
}

/** The fields of a memory edit that changed, trimmed; `undefined` when nothing did or one is blank. */
export function memoryPatch<D extends string>(
  before: { title: string; content: string; domain: D },
  after: { title: string; content: string; domain: D },
): { title?: string; content?: string; domain?: D } | undefined {
  const title = after.title.trim();
  if (!title || !after.content.trim()) return undefined;
  const patch: { title?: string; content?: string; domain?: D } = {};
  if (title !== before.title) patch.title = title;
  if (after.content !== before.content) patch.content = after.content;
  if (after.domain !== before.domain) patch.domain = after.domain;
  return Object.keys(patch).length > 0 ? patch : undefined;
}

/** The fields of a task edit that changed; `notes: null` clears them. `undefined` for none or a blank title. */
export function taskPatch(
  before: { title: string; notes: string | null },
  after: { title: string; notes: string },
): { title?: string; notes?: string | null } | undefined {
  const title = after.title.trim();
  if (!title) return undefined;
  const notes = after.notes.trim() ? after.notes.trim() : null;
  const patch: { title?: string; notes?: string | null } = {};
  if (title !== before.title) patch.title = title;
  if (notes !== (before.notes ?? null)) patch.notes = notes;
  return Object.keys(patch).length > 0 ? patch : undefined;
}
