import { Lock, Trash2 } from "lucide-react";
import { useId, useState } from "react";
import {
  api,
  DOMAINS,
  type Domain,
  type PrivacyPolicy,
  type Space,
} from "../../api";
import { BottomSheet } from "../../components/BottomSheet";
import { Button, ErrorNote, Input } from "../../components/ui";
import { message as errorMessage } from "../../hooks";
import { domainLabel } from "../../labels";
import {
  briefCounter,
  MAX_SPACE_BRIEF_CHARS,
  MAX_SPACE_NAME_CHARS,
  MAX_SPACE_PINNED_SOURCES,
  selectableSources,
  sourceSlugLabel,
  SPACE_DELETE_COPY,
  togglePinnedSource,
  validateSpaceDraft,
} from "./spacesModel";

/**
 * Lazy-loaded modal for creating, editing, and non-destructively deleting a taint-scoped Space
 * (Issue #107, `ADR-072`). Kept out of the initial core bundle.
 */
export default function SpaceModal({
  open,
  space,
  availableSources,
  policy,
  onClose,
  onSaved,
  onDeleted,
}: {
  open: boolean;
  /** `undefined` creates a new Space; a `Space` edits or deletes it. */
  space?: Space;
  availableSources: readonly string[];
  policy?: PrivacyPolicy;
  onClose: () => void;
  onSaved: (saved: Space, created: boolean) => void;
  onDeleted: (spaceId: string) => void;
}) {
  const formId = useId();
  const [name, setName] = useState(space?.name ?? "");
  const [brief, setBrief] = useState(space?.brief ?? "");
  const [domain, setDomain] = useState<Domain>(space?.domain ?? "notes");
  const [localOnlyFloor, setLocalOnlyFloor] = useState(space?.local_only_floor ?? true);
  const [pinnedSources, setPinnedSources] = useState<string[]>(space?.pinned_sources ?? []);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();

  const domainIsLocalOnly = policy?.domain_policies[domain] === "local_only";
  const counter = briefCounter(brief);
  const sources = selectableSources(availableSources, pinnedSources);

  async function save() {
    const validation = validateSpaceDraft({ name, brief, pinnedSources });
    if (validation) {
      setError(validation);
      return;
    }
    setBusy(true);
    setError(undefined);
    try {
      const payload = {
        name: name.trim(),
        brief: brief.trim(),
        domain,
        local_only_floor: localOnlyFloor,
        pinned_sources: pinnedSources,
      };
      const saved = space
        ? await api.updateSpace(space.id, payload)
        : await api.createSpace(payload);
      onSaved(saved, !space);
    } catch (cause) {
      setError(errorMessage(cause));
    } finally {
      setBusy(false);
    }
  }

  async function remove() {
    if (!space) return;
    setBusy(true);
    setError(undefined);
    try {
      await api.deleteSpace(space.id);
      onDeleted(space.id);
    } catch (cause) {
      setError(errorMessage(cause));
    } finally {
      setBusy(false);
    }
  }

  return (
    <BottomSheet
      open={open}
      onClose={() => !busy && onClose()}
      title={space ? "Edit Space" : "New Space"}
      description="Scopes a group of chats to a privacy domain, optional local-only floor, project brief, and pinned sources."
      actions={
        confirmDelete && space ? (
          <>
            <Button disabled={busy} onClick={() => setConfirmDelete(false)}>
              Cancel
            </Button>
            <Button look="danger" disabled={busy} onClick={() => void remove()}>
              Delete Space
            </Button>
          </>
        ) : (
          <>
            <Button disabled={busy} onClick={onClose}>
              Cancel
            </Button>
            {space && (
              <Button look="danger" disabled={busy} onClick={() => setConfirmDelete(true)}>
                <Trash2 aria-hidden className="size-4" />
                Delete…
              </Button>
            )}
            <Button look="primary" type="submit" form={formId} disabled={busy || counter.over}>
              {space ? "Save Space" : "Create Space"}
            </Button>
          </>
        )
      }
    >
      {confirmDelete && space ? (
        <div className="flex flex-col gap-2 rounded-xl border border-line bg-raised/60 p-3 text-sm">
          <p className="font-medium">Delete &ldquo;{space.name}&rdquo;?</p>
          <p className="text-muted">{SPACE_DELETE_COPY}</p>
          <ErrorNote>{error}</ErrorNote>
        </div>
      ) : (
        <form
          id={formId}
          onSubmit={(event) => {
            event.preventDefault();
            void save();
          }}
          className="flex max-h-[60vh] flex-col gap-3.5 overflow-y-auto pr-0.5 text-sm"
        >
          <label className="flex flex-col gap-1">
            <span className="font-medium">Name</span>
            <Input
              value={name}
              onChange={(event) => setName(event.target.value)}
              maxLength={MAX_SPACE_NAME_CHARS}
              placeholder="e.g. Tax Return 2026, Home Remodel"
              autoFocus
              disabled={busy}
            />
          </label>

          <label className="flex flex-col gap-1">
            <span className="flex items-center justify-between">
              <span className="font-medium">Project brief (optional)</span>
              <span className={`text-xs ${counter.over ? "text-danger" : "text-muted"}`}>
                {counter.count} / {MAX_SPACE_BRIEF_CHARS}
              </span>
            </span>
            <textarea
              value={brief}
              onChange={(event) => setBrief(event.target.value)}
              maxLength={MAX_SPACE_BRIEF_CHARS + 20}
              rows={3}
              disabled={busy}
              placeholder="Short context injected into each turn in this Space."
              className="w-full resize-none rounded-lg border border-line bg-bg px-3 py-2 text-sm text-text placeholder:text-muted focus:border-line-strong focus:outline-none"
            />
          </label>

          <label className="flex flex-col gap-1">
            <span className="font-medium">Privacy domain</span>
            <select
              value={domain}
              onChange={(event) => setDomain(event.target.value as Domain)}
              disabled={busy}
              className="min-h-10 rounded-lg border border-line bg-bg px-3 text-sm text-text focus:border-line-strong focus:outline-none"
            >
              {DOMAINS.map((d) => (
                <option key={d} value={d}>
                  {domainLabel[d]}
                </option>
              ))}
            </select>
          </label>

          <label className="flex items-start gap-2.5 rounded-xl border border-line bg-raised/40 p-3">
            <input
              type="checkbox"
              checked={localOnlyFloor || domainIsLocalOnly}
              disabled={busy || domainIsLocalOnly}
              onChange={(event) => setLocalOnlyFloor(event.target.checked)}
              className="mt-0.5 size-4 accent-text"
            />
            <span className="flex flex-col gap-0.5">
              <span className="flex items-center gap-1.5 font-medium">
                <Lock aria-hidden className="size-3.5 text-muted" />
                Keep all turns local
              </span>
              <span className="text-xs text-muted">
                {domainIsLocalOnly
                  ? `${domainLabel[domain]} is already local-only under your privacy policy.`
                  : "Pins every turn in this Space to this machine so nothing can reach cloud models or web search."}
              </span>
            </span>
          </label>

          {sources.length > 0 && (
            <fieldset className="flex flex-col gap-1.5">
              <legend className="font-medium">
                Pinned sources ({pinnedSources.length} / {MAX_SPACE_PINNED_SOURCES})
              </legend>
              <p className="text-xs text-muted">
                Prioritize matching memories from these drop folders, repos, or connectors during recall.
              </p>
              <div className="flex max-h-32 flex-col gap-1 overflow-y-auto rounded-lg border border-line p-2">
                {sources.map((slug) => {
                  const checked = pinnedSources.includes(slug);
                  return (
                    <label key={slug} className="flex items-center gap-2 py-0.5 text-xs">
                      <input
                        type="checkbox"
                        checked={checked}
                        disabled={busy || (!checked && pinnedSources.length >= MAX_SPACE_PINNED_SOURCES)}
                        onChange={() => setPinnedSources((prev) => togglePinnedSource(prev, slug))}
                        className="size-3.5 accent-text"
                      />
                      <span className="truncate">{sourceSlugLabel(slug)}</span>
                    </label>
                  );
                })}
              </div>
            </fieldset>
          )}

          <ErrorNote>{error}</ErrorNote>
        </form>
      )}
    </BottomSheet>
  );
}
