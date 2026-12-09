import { Check, Copy, RefreshCw, ShieldCheck } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { api } from "../api";
import { Section } from "../components";
import { Badge, Button, ErrorNote } from "../components/ui";
import { formatDate } from "../labels";
import {
  canRunPrivacyDiagnostics,
  checkBadge,
  type DoctorViewState,
  fetchDoctorState,
  formatDoctorJson,
  formatDoctorSummaryLine,
  INITIAL_DOCTOR_STATE,
  overallBadge,
  REMOTE_DIAGNOSTICS_NOTE,
  showRemediation,
} from "./doctorModel";

/**
 * Settings → Privacy → Privacy Diagnostics (Issue #106, ADR-070, lazy-loaded).
 *
 * On paired E2EE devices (`isRemote`), renders a calm local-only notice and makes zero
 * `/api/v1/diagnostics/doctor` requests.
 */
export function PrivacyDiagnosticsCard({ isRemote }: { isRemote: boolean }) {
  if (!canRunPrivacyDiagnostics(isRemote)) {
    return (
      <Section
        title="Privacy diagnostics"
        description="Read-only security and privacy self-audit for this host."
      >
        <p className="rounded-xl border border-line bg-panel px-4 py-3 text-sm text-muted">
          {REMOTE_DIAGNOSTICS_NOTE}
        </p>
      </Section>
    );
  }
  return <PrivacyDiagnosticsLocal />;
}

function PrivacyDiagnosticsLocal() {
  const [state, setState] = useState<DoctorViewState>(INITIAL_DOCTOR_STATE);
  const [copied, setCopied] = useState(false);
  const copyTimer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const mounted = useRef(true);

  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
      if (copyTimer.current) clearTimeout(copyTimer.current);
    };
  }, []);

  async function runCheck() {
    if (state.running) return;
    const starting: DoctorViewState = { ...state, running: true, error: null };
    setState(starting);
    const next = await fetchDoctorState(starting, api.diagnosticsDoctor);
    if (mounted.current) {
      setState(next);
    }
  }

  async function copyJson() {
    if (!state.report || !navigator.clipboard?.writeText) return;
    try {
      await navigator.clipboard.writeText(formatDoctorJson(state.report));
      if (!mounted.current) return;
      setCopied(true);
      if (copyTimer.current) clearTimeout(copyTimer.current);
      copyTimer.current = setTimeout(() => {
        if (mounted.current) setCopied(false);
      }, 2000);
    } catch {
      // Ignore clipboard permission errors quietly.
    }
  }

  const report = state.report;
  const overall = report ? overallBadge(report.summary.overall) : null;

  return (
    <Section
      title="Privacy diagnostics"
      description="Read-only self-audit of vault permissions, encryption, local model isolation, MCP approval gates, transport, and privacy routing. Emits zero personal data."
      actions={
        <div className="flex flex-wrap items-center gap-2">
          {overall && <Badge tone={overall.tone}>{overall.label}</Badge>}
          {report && (
            <Button look="secondary" onClick={() => void copyJson()}>
              {copied ? <Check aria-hidden className="size-4" /> : <Copy aria-hidden className="size-4" />}
              {copied ? "Copied" : "Copy JSON"}
            </Button>
          )}
          <Button look="primary" disabled={state.running} onClick={() => void runCheck()}>
            {report ? (
              <RefreshCw
                aria-hidden
                className={`size-4 ${state.running ? "motion-safe:animate-spin" : ""}`}
              />
            ) : (
              <ShieldCheck aria-hidden className="size-4" />
            )}
            {state.running ? "Checking…" : report ? "Re-run" : "Run check"}
          </Button>
        </div>
      }
    >
      <ErrorNote>{state.error}</ErrorNote>

      {!report && !state.running && !state.error && (
        <p className="rounded-xl border border-line bg-panel px-4 py-3 text-sm text-muted">
          Run a local self-audit to verify vault ACLs, encryption posture, loopback isolation, MCP
          approval gates, transport security, and privacy guardrails.
        </p>
      )}

      {report && (
        <div className="flex flex-col gap-3 rounded-xl border border-line bg-panel p-4">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted">
            <span className="font-medium text-text tabular-nums">
              {formatDoctorSummaryLine(report.summary)}
            </span>
            <time dateTime={report.checked_at} className="tabular-nums">
              Checked {formatDate(report.checked_at)}
            </time>
          </div>
          <ul role="list" className="flex flex-col divide-y divide-line">
            {report.checks.map((check) => {
              const pill = checkBadge(check.status);
              return (
                <li key={check.id} className="flex flex-col gap-1.5 py-3 first:pt-1 last:pb-0">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-medium text-text">{check.title}</span>
                    <Badge tone={pill.tone}>{pill.label}</Badge>
                  </div>
                  <p className="text-sm text-muted">{check.summary}</p>
                  {showRemediation(check) && (
                    <p className="rounded-lg bg-raised px-3 py-2 text-xs text-text">
                      <span className="font-medium">Fix: </span>
                      {check.remediation}
                    </p>
                  )}
                </li>
              );
            })}
          </ul>
        </div>
      )}
    </Section>
  );
}
