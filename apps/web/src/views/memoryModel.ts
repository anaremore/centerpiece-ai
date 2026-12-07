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

// ---- Issue #79: memory lifecycle (Active | Outdated | Archived) and possible conflicts ----

/** Which pill a memory belongs under. */
export type MemoryState = "active" | "outdated" | "archived";

export const MEMORY_STATES: readonly { value: MemoryState; label: string }[] = [
  { value: "active", label: "Active" },
  { value: "outdated", label: "Outdated" },
  { value: "archived", label: "Archived" },
];

interface Lifecycle {
  superseded_by?: string | null;
  superseded_at?: string | null;
  archived_at?: string | null;
}

/** Archived wins over outdated: restoring brings back both, and archiving was the user's choice. */
export function memoryState(memory: Lifecycle): MemoryState {
  if (memory.archived_at) return "archived";
  if (memory.superseded_by) return "outdated";
  return "active";
}

/** The memories under one pill, in the order given. */
export function memoriesIn<M extends Lifecycle>(memories: readonly M[] | undefined, state: MemoryState) {
  return memories?.filter((memory) => memoryState(memory) === state);
}

/**
 * The list request behind a pill: the active one asks for active memories only (the daemon's
 * default); the others ask for every state (a memory can be both outdated and archived) and pick
 * theirs with `memoriesIn`.
 */
export function lifecycleQuery(state: MemoryState): {
  include_superseded?: boolean;
  include_archived?: boolean;
  limit?: number;
} {
  return state === "active" ? {} : { include_superseded: true, include_archived: true, limit: 500 };
}

/** When a memory left the active list, for the note on its row; `undefined` while active. */
export function lifecycleNote(memory: Lifecycle): { label: string; at?: string } | undefined {
  switch (memoryState(memory)) {
    case "archived":
      return { label: "Archived", at: memory.archived_at ?? undefined };
    case "outdated":
      return { label: "Replaced by a newer memory", at: memory.superseded_at ?? undefined };
    default:
      return undefined;
  }
}

export type ConflictKeepChoice = "old" | "new" | "both";

interface ConflictSide extends Lifecycle {
  trust: "trusted_user" | "untrusted_external";
}

/**
 * Why a choice would be refused before asking the daemon, mirroring its rules: the memory to keep
 * must still be active (`memory_inactive`), and an imported memory never replaces one the user
 * saved (`untrusted_cannot_supersede`). `undefined` when the choice is allowed. "Keep both" hides
 * nothing, so it is always allowed.
 */
export function keepRefusal(
  conflict: { old: ConflictSide; new: ConflictSide },
  keep: ConflictKeepChoice,
): string | undefined {
  if (keep === "both") return undefined;
  const kept = keep === "old" ? conflict.old : conflict.new;
  const other = keep === "old" ? conflict.new : conflict.old;
  if (memoryState(kept) !== "active") return "This one is archived or outdated; restore it first.";
  if (kept.trust === "untrusted_external" && other.trust === "trusted_user") {
    return "An imported memory cannot replace one you saved yourself.";
  }
  return undefined;
}

/**
 * What to do when the daemon refuses a resolution: drop the card when it no longer needs the
 * user (already settled, or gone), otherwise keep it with the daemon's reason and refresh both
 * lists so the card shows what changed.
 */
export function conflictRefusal(
  code: string,
  daemonMessage: string,
): { drop: boolean; note?: string; reload: boolean } {
  switch (code) {
    case "conflict_settled":
    case "not_found":
      return { drop: true, reload: true };
    case "untrusted_cannot_supersede":
      return { drop: false, note: daemonMessage, reload: false };
    case "memory_inactive":
      return { drop: false, note: daemonMessage, reload: true };
    default:
      return { drop: false, note: daemonMessage, reload: false };
  }
}
