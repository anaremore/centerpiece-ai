/** Issue #20: slugs for a second (third…) Google account or mailbox, from a short label. */

/** Names the daemon's Google routes use, never an account slug. */
const RESERVED = new Set(["status", "oauth"]);
const MAX_SLUG = 32;

/** A connector slug from a short label: `a-z`, `0-9`, `-`, `_`, at most 32 characters. */
export function slugFromLabel(label: string): string {
  return label
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, "-")
    .replace(/^[-_]+/, "")
    .slice(0, MAX_SLUG)
    .replace(/[-_]+$/, "");
}

/** `label`'s slug (or `fallback`), with `-2`, `-3`… added while it is taken or reserved. */
export function uniqueSlug(label: string, fallback: string, taken: Iterable<string>): string {
  const used = new Set(taken);
  const base = slugFromLabel(label) || fallback;
  if (!used.has(base) && !RESERVED.has(base)) return base;
  for (let n = 2; ; n += 1) {
    const suffix = `-${n}`;
    const candidate = `${base.slice(0, MAX_SLUG - suffix.length)}${suffix}`;
    if (!used.has(candidate)) return candidate;
  }
}
