import { CheckCircle2, ShieldAlert, XCircle } from "lucide-react";
import { useRef, useState } from "react";
import { api } from "../api";
import {
  approvalLabel,
  type ApprovalPrompt,
  canDecideInline,
  diffText,
  failureText,
  type InlinePhase,
  isExpired,
  settledText,
} from "./inlineApprovalModel";
import { Button } from "./ui";

/** Longest tool output echoed under "Approved and ran." */
const OUTPUT_PREVIEW_CHARS = 280;

/**
 * Every tool call of a turn that waits for the user, decided right in the conversation
 * (Issue #30). An approval the daemon did not name (an older daemon) links to Pulse instead.
 */
export function InlineApprovals({
  approvals,
  onOpenPulse,
}: {
  approvals: ApprovalPrompt[];
  onOpenPulse: () => void;
}) {
  const named = approvals.filter(canDecideInline);
  const unnamed = approvals.length - named.length;
  return (
    <>
      {named.map((approval) => (
        <InlineApproval key={approval.approval_id} approval={approval} />
      ))}
      {unnamed > 0 && (
        <section
          aria-label="Waiting for approval"
          className="flex flex-wrap items-center gap-3 rounded-xl border border-ask/50 bg-panel p-3"
        >
          <ShieldAlert aria-hidden className="size-4 shrink-0 text-ask" />
          <p className="min-w-0 grow">
            {unnamed === 1
              ? `${approvalLabel(approvals.find((a) => !canDecideInline(a)) ?? {})} waits for your approval.`
              : `${unnamed} tool calls wait for your approval.`}
          </p>
          <Button className="min-h-11 md:min-h-9" onClick={onOpenPulse}>
            Open Pending Approvals
          </Button>
        </section>
      )}
    </>
  );
}

/** One tool call: what it will do, as plain text, with `[Approve & Run]` and `[Reject]`. */
export function InlineApproval({ approval }: { approval: ApprovalPrompt & { approval_id: string } }) {
  const [phase, setPhase] = useState<InlinePhase>({ kind: "pending" });
  /** The approval was recorded as approved: a retry only runs it, it does not decide again. */
  const approved = useRef(false);
  const id = approval.approval_id;
  const label = approvalLabel(approval);
  const diff = diffText(approval);

  async function settle(work: () => Promise<InlinePhase>, action: "approve" | "reject" | "consent") {
    setPhase({ kind: "busy", action });
    try {
      setPhase(await work());
    } catch (cause) {
      setPhase({ kind: "failed", message: failureText(cause) });
    }
  }

  async function execute(consentToken?: string): Promise<InlinePhase> {
    const result = await api.executeApproval(id, consentToken);
    return result.kind === "consent_required"
      ? { kind: "consent", consent: result }
      : { kind: "ran", output: result };
  }

  function approveAndRun() {
    void settle(async () => {
      if (!approved.current) {
        await api.decideApproval(id, "approved");
        approved.current = true;
      }
      return execute();
    }, "approve");
  }

  function reject() {
    void settle(async () => {
      await api.decideApproval(id, "rejected");
      return { kind: "rejected" };
    }, "reject");
  }

  const busy = phase.kind === "busy";
  const settled = settledText(phase);
  const expired = phase.kind === "pending" && isExpired(approval, Date.now());

  return (
    <section
      aria-label={`Approval: ${label}`}
      className="rounded-xl border border-ask/50 bg-panel p-3"
    >
      <div className="flex items-center gap-2">
        {phase.kind === "ran" && !phase.output.is_error ? (
          <CheckCircle2 aria-hidden className="size-4 shrink-0 text-local" />
        ) : phase.kind === "rejected" || phase.kind === "cancelled" ? (
          <XCircle aria-hidden className="size-4 shrink-0 text-muted" />
        ) : (
          <ShieldAlert aria-hidden className="size-4 shrink-0 text-ask" />
        )}
        <p className="min-w-0 grow font-medium wrap-anywhere">{label}</p>
      </div>
      {diff ? (
        <pre className="mt-2 max-h-48 overflow-auto rounded-lg bg-raised px-2 py-1.5 font-mono text-xs whitespace-pre-wrap wrap-anywhere">
          {diff}
        </pre>
      ) : (
        <p className="mt-1 text-sm text-muted">This tool call waits for your approval.</p>
      )}

      <div aria-live="polite" className="mt-2">
        {settled ? (
          <>
            <p className="text-sm">{settled}</p>
            {phase.kind === "ran" && phase.output.text && (
              <p className="mt-1 line-clamp-4 text-xs whitespace-pre-wrap text-muted wrap-anywhere">
                {phase.output.text.slice(0, OUTPUT_PREVIEW_CHARS)}
              </p>
            )}
          </>
        ) : phase.kind === "consent" ? (
          <div className="rounded-lg border border-line p-2">
            <p className="text-sm">{phase.consent.message}</p>
            <div className="mt-2 flex flex-wrap gap-2">
              <Button
                look="primary"
                className="min-h-11 md:min-h-9"
                onClick={() => {
                  const token = phase.consent.consent_token;
                  void settle(() => execute(token), "consent");
                }}
              >
                Allow &amp; Run
              </Button>
              <Button
                className="min-h-11 md:min-h-9"
                onClick={() => setPhase({ kind: "cancelled" })}
              >
                Cancel
              </Button>
            </div>
          </div>
        ) : (
          <>
            {phase.kind === "failed" && (
              <p role="alert" className="mb-2 text-sm text-danger">
                {phase.message}
              </p>
            )}
            {expired && <p className="mb-2 text-sm text-muted">This approval may have expired.</p>}
            <div className="flex flex-wrap gap-2">
              <Button
                look="primary"
                className="min-h-11 md:min-h-9"
                disabled={busy}
                onClick={approveAndRun}
              >
                {busy && phase.action !== "reject" ? "Running…" : "Approve & Run"}
              </Button>
              <Button
                look="danger"
                className="min-h-11 md:min-h-9"
                disabled={busy || approved.current}
                onClick={reject}
              >
                {busy && phase.action === "reject" ? "Rejecting…" : "Reject"}
              </Button>
            </div>
          </>
        )}
      </div>
    </section>
  );
}
