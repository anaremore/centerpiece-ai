import { AlertTriangle, Cloud, ShieldAlert } from "lucide-react";
import { useEffect, useId, useRef, useState } from "react";
import {
  api,
  ApiError,
  type AskCloudExecuteResponse,
  type AskCloudScan,
  type Message,
} from "../../api";
import { BottomSheet } from "../../components/BottomSheet";
import { Button, ErrorNote } from "../../components/ui";
import { message as errorMessage } from "../../hooks";
import {
  ASK_CLOUD_DISCLOSURE,
  canApproveAskCloud,
  deidentifiedCharCounter,
  hardPiiLabel,
  MAX_DEIDENTIFIED_CHARS,
  warningCount,
} from "./askCloudModel";

/**
 * Lazy-loaded modal for Issue #91 (`ADR-074`): "Ask Cloud (De-identified)…"
 * (Local Boss -> Cloud Consultant -> Local Join). Kept out of the initial core bundle.
 */
export default function AskCloudModal({
  open,
  threadId,
  message,
  onClose,
  onCompleted,
}: {
  open: boolean;
  threadId: string;
  message: Message;
  onClose: () => void;
  onCompleted: (result: AskCloudExecuteResponse) => void;
}) {
  const textareaId = useId();
  const [draftId, setDraftId] = useState<string>();
  const [text, setText] = useState("");
  const [approvedSha256, setApprovedSha256] = useState<string>();
  const [scan, setScan] = useState<AskCloudScan>();
  const [disclosure, setDisclosure] = useState(ASK_CLOUD_DISCLOSURE);
  const [ackWarnings, setAckWarnings] = useState(false);
  const [loadingDraft, setLoadingDraft] = useState(true);
  const [scanning, setScanning] = useState(false);
  const [executing, setExecuting] = useState(false);
  const [error, setError] = useState<string>();
  const [draftReloadKey, setDraftReloadKey] = useState(0);
  const [needsNewDraft, setNeedsNewDraft] = useState(false);
  const scanSeq = useRef(0);
  const scanTimer = useRef<number | undefined>(undefined);

  function clearScanTimer() {
    if (scanTimer.current !== undefined) {
      window.clearTimeout(scanTimer.current);
      scanTimer.current = undefined;
    }
  }

  useEffect(() => {
    return () => {
      scanSeq.current += 1;
      clearScanTimer();
    };
  }, []);

  useEffect(() => {
    let active = true;
    scanSeq.current += 1;
    clearScanTimer();
    setLoadingDraft(true);
    setScanning(false);
    setError(undefined);
    setNeedsNewDraft(false);
    setDraftId(undefined);
    setApprovedSha256(undefined);
    setScan(undefined);
    setAckWarnings(false);

    void api
      .askCloudDraft(threadId, message.id)
      .then((res) => {
        if (!active) return;
        setDraftId(res.draft_id);
        setText(res.draft_text);
        setApprovedSha256(res.payload_sha256);
        setScan(res.scan);
        setDisclosure(res.disclosure || ASK_CLOUD_DISCLOSURE);
      })
      .catch((cause) => {
        if (!active) return;
        setError(errorMessage(cause));
        setNeedsNewDraft(true);
      })
      .finally(() => {
        if (active) setLoadingDraft(false);
      });

    return () => {
      active = false;
    };
  }, [threadId, message.id, draftReloadKey]);

  function regenerateDraft() {
    if (executing || loadingDraft) return;
    setDraftReloadKey((k) => k + 1);
  }

  function onEditText(next: string) {
    setText(next);
    setApprovedSha256(undefined);
    setAckWarnings(false);
    setError(undefined);
    clearScanTimer();
    if (!draftId) return;
    const counter = deidentifiedCharCounter(next);
    if (counter.over) {
      setScanning(false);
      return;
    }
    const seq = ++scanSeq.current;
    setScanning(true);
    scanTimer.current = window.setTimeout(() => {
      scanTimer.current = undefined;
      if (seq !== scanSeq.current) return;
      void api
        .askCloudScan(threadId, draftId, next)
        .then((res) => {
          if (seq !== scanSeq.current) return;
          setApprovedSha256(res.payload_sha256);
          setScan(res.scan);
        })
        .catch((cause) => {
          if (seq !== scanSeq.current) return;
          setError(errorMessage(cause));
          if (
            cause instanceof ApiError &&
            (cause.code === "draft_not_found" || cause.code === "draft_expired")
          ) {
            setDraftId(undefined);
            setNeedsNewDraft(true);
          }
        })
        .finally(() => {
          if (seq === scanSeq.current) setScanning(false);
        });
    }, 250);
  }

  async function approveAndSend() {
    if (!draftId || !approvedSha256) return;
    clearScanTimer();
    setExecuting(true);
    setError(undefined);
    try {
      const result = await api.askCloudExecute(threadId, {
        draft_id: draftId,
        text,
        approved_sha256: approvedSha256,
        ack_warnings: ackWarnings,
      });
      onCompleted(result);
    } catch (cause) {
      setError(errorMessage(cause));
      setNeedsNewDraft(true);
      const retryableValidation =
        cause instanceof ApiError &&
        (cause.code === "empty_payload" ||
          cause.code === "payload_too_long" ||
          cause.code === "payload_hash_mismatch" ||
          cause.code === "payload_not_scanned" ||
          cause.code === "hard_pii_detected" ||
          cause.code === "warnings_unacknowledged");
      // Any other failure means the single-use draft was consumed, expired, or invalidated.
      if (!retryableValidation) {
        setDraftId(undefined);
        setApprovedSha256(undefined);
      }
      setExecuting(false);
    }
  }

  const counter = deidentifiedCharCounter(text);
  const warnings = warningCount(scan);
  const canApprove = canApproveAskCloud({
    text,
    scan,
    approvedSha256,
    ackWarnings,
    scanning,
    busy: loadingDraft || executing,
  });

  return (
    <BottomSheet
      open={open}
      onClose={() => !executing && onClose()}
      title="Ask Cloud (De-identified)…"
      description="Review and edit the general question below before anything leaves this device."
      actions={
        <>
          <Button disabled={executing} onClick={onClose}>
            Cancel
          </Button>
          {needsNewDraft && !loadingDraft && (
            <Button disabled={executing} onClick={regenerateDraft}>
              New Draft
            </Button>
          )}
          <Button
            look="primary"
            disabled={!canApprove}
            onClick={() => void approveAndSend()}
          >
            <Cloud aria-hidden className="size-4" />
            {executing ? "Consulting cloud & joining locally…" : "Approve & Send"}
          </Button>
        </>
      }
    >
      <div className="flex max-h-[65vh] flex-col gap-3.5 overflow-y-auto pr-0.5 text-sm">
        {loadingDraft ? (
          <div className="rounded-xl border border-line bg-raised/50 p-4 text-muted" role="status">
            <span className="motion-safe:animate-pulse">
              Local model is drafting a de-identified question…
            </span>
          </div>
        ) : (
          <>
            <label htmlFor={textareaId} className="flex flex-col gap-1.5">
              <span className="flex items-center justify-between">
                <span className="font-medium">Exact text to send to cloud</span>
                <span
                  className={`font-mono text-xs ${counter.over ? "text-danger font-semibold" : "text-muted"}`}
                >
                  {counter.count} / {MAX_DEIDENTIFIED_CHARS}
                </span>
              </span>
              <textarea
                id={textareaId}
                value={text}
                onChange={(event) => onEditText(event.target.value)}
                rows={5}
                disabled={executing || !draftId}
                placeholder="Write a concise, general question without personal details…"
                className="w-full resize-none rounded-lg border border-line bg-bg px-3 py-2 text-sm text-text placeholder:text-muted focus:border-line-strong focus:outline-none disabled:opacity-60"
              />
              {scanning && (
                <span className="text-xs text-muted" role="status">
                  Scanning for PII and private overlap…
                </span>
              )}
            </label>

            {scan?.has_hard_pii && (
              <div
                role="alert"
                className="flex flex-col gap-1.5 rounded-xl border border-danger/40 bg-danger/10 p-3 text-xs text-text"
              >
                <p className="flex items-center gap-1.5 font-semibold text-danger">
                  <ShieldAlert aria-hidden className="size-4 shrink-0" />
                  Blocked: sensitive identifier detected
                </p>
                <p className="text-muted">
                  Remove the detected personal details before sending:
                </p>
                <div className="flex flex-wrap gap-1.5">
                  {scan.hard_pii_categories.map((cat) => (
                    <span
                      key={cat}
                      className="rounded-full border border-danger/40 bg-bg px-2 py-0.5 font-medium text-danger"
                    >
                      {hardPiiLabel(cat)}
                    </span>
                  ))}
                </div>
              </div>
            )}

            {scan && !scan.has_hard_pii && warnings > 0 && (
              <div className="flex flex-col gap-2 rounded-xl border border-ask/40 bg-ask/10 p-3 text-xs">
                <p className="flex items-center gap-1.5 font-semibold text-ask">
                  <AlertTriangle aria-hidden className="size-4 shrink-0" />
                  Possible private overlap ({warnings})
                </p>
                <ul className="list-disc space-y-1 pl-4 text-muted">
                  {scan.entity_warnings.map((warning) => (
                    <li key={`ent:${warning}`}>{warning}</li>
                  ))}
                  {scan.overlap_warnings.map((warning) => (
                    <li key={`ov:${warning}`}>{warning}</li>
                  ))}
                </ul>
                <label className="mt-1 flex items-start gap-2 pt-1 text-text">
                  <input
                    type="checkbox"
                    checked={ackWarnings}
                    disabled={executing || scanning}
                    onChange={(event) => setAckWarnings(event.target.checked)}
                    className="mt-0.5 size-4 accent-text"
                  />
                  <span>
                    I reviewed these warnings and confirm this text contains no private details I
                    want to keep on this device.
                  </span>
                </label>
              </div>
            )}

            <div className="rounded-xl border border-line bg-raised/40 p-3 text-xs leading-relaxed text-muted">
              {disclosure}
            </div>
          </>
        )}

        <ErrorNote>{error}</ErrorNote>
      </div>
    </BottomSheet>
  );
}
