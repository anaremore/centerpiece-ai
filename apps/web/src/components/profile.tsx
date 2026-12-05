import { useCallback, useEffect, useState } from "react";
import { api, type ProfileProposal, type ProfileUpdate } from "../api";
import { domainLabel } from "../labels";

/**
 * Living System Prompts in a conversation: the latest profile confirmation (with 1-tap undo) and
 * the oldest pending suggestion. Conversation is the input surface; there are no forms.
 *
 * Paired devices cannot reach the profile routes (they answer `404`), so nothing is shown there.
 */
export function useProfileInline() {
  const [update, setUpdate] = useState<ProfileUpdate>();
  const [proposal, setProposal] = useState<ProfileProposal>();
  const [busy, setBusy] = useState(false);

  const refresh = useCallback(async () => {
    try {
      setProposal((await api.profile()).proposals[0]);
    } catch {
      setProposal(undefined);
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  async function undo() {
    if (busy || !update || update.undone) return;
    setBusy(true);
    try {
      // Bound to this confirmation's change: a newer change is never rolled back by an old pill.
      const result = await api.undoProfile(update.revision_id);
      if (result.undone) setUpdate(result.undone);
    } catch {
      // Stale (a newer change exists) or offline: the confirmation stays; Pulse can still undo.
    } finally {
      setBusy(false);
    }
  }

  async function decide(id: string, decision: "approve" | "dismiss") {
    if (busy) return;
    setBusy(true);
    try {
      const result = await api.decideProposal(id, decision);
      if (result.revision) setUpdate(result.revision);
    } catch {
      // Expired or already decided elsewhere: the refresh below shows the next one.
    } finally {
      await refresh();
      setBusy(false);
    }
  }

  return { update, setUpdate, proposal, refresh, undo, decide, busy };
}

function describe(kind: ProfileProposal["kind"], domain: ProfileUpdate["domain"]) {
  return kind === "style" || !domain ? "style" : `${domainLabel[domain]} goal`;
}

/** A quiet inline confirmation of a profile change, e.g. `Remembered · Goal: … [Undo]`. */
export function ProfileUpdatePill({
  update,
  busy,
  onUndo,
}: {
  update: ProfileUpdate;
  busy: boolean;
  onUndo: () => void;
}) {
  return (
    <div
      role="status"
      className="mx-auto flex max-w-full items-center gap-2 rounded-full border border-line bg-panel px-3 py-1 text-xs text-muted"
    >
      <span className="min-w-0 truncate">
        {update.undone ? "Undone" : "Remembered"}
        {update.domain && update.domain !== "public" ? ` · ${domainLabel[update.domain]}` : ""}
        {" · "}
        {update.summary}
      </span>
      {!update.undone && (
        <button
          type="button"
          className="shrink-0 font-medium text-text underline-offset-2 hover:underline disabled:opacity-50"
          disabled={busy}
          onClick={onUndo}
        >
          Undo
        </button>
      )}
    </div>
  );
}

/** One line above the composer: `Remember this Finance goal: …? [Yes] [No]`. */
export function ProposalStrip({
  proposal,
  busy,
  onDecide,
}: {
  proposal: ProfileProposal;
  busy: boolean;
  onDecide: (decision: "approve" | "dismiss") => void;
}) {
  return (
    <div className="flex items-center gap-2 border-t border-line bg-panel px-3 py-1.5 text-xs text-muted">
      <span className="min-w-0 flex-1 truncate" title={proposal.text}>
        Remember this {describe(proposal.kind, proposal.domain)}:{" "}
        <span className="text-text">{proposal.text}</span>?
      </span>
      <button
        type="button"
        className="shrink-0 rounded-md px-2 py-0.5 font-medium text-text hover:bg-raised disabled:opacity-50"
        disabled={busy}
        onClick={() => onDecide("approve")}
      >
        Yes
      </button>
      <button
        type="button"
        className="shrink-0 rounded-md px-2 py-0.5 hover:bg-raised disabled:opacity-50"
        disabled={busy}
        onClick={() => onDecide("dismiss")}
      >
        No
      </button>
    </div>
  );
}
