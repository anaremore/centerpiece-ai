/**
 * Pure presentation & state helpers for Settings → Privacy → Privacy Diagnostics
 * (Issue #106, ADR-070).
 *
 * Imports no browser runtime so `node --test` executes every test directly.
 */

export type DoctorStatus = "pass" | "warn" | "fail";

export interface DoctorCheck {
  id: string;
  title: string;
  status: DoctorStatus;
  summary: string;
  remediation?: string;
}

export interface DoctorSummary {
  pass: number;
  warn: number;
  fail: number;
  overall: DoctorStatus;
}

export interface DoctorReport {
  checked_at: string;
  summary: DoctorSummary;
  checks: DoctorCheck[];
}

export type DoctorBadgeTone = "local" | "ask" | "danger";

export interface DoctorBadge {
  label: string;
  tone: DoctorBadgeTone;
}

export const REMOTE_DIAGNOSTICS_NOTE =
  "Security self-audit runs on this computer only and is unavailable over a remote session.";

export const UNAVAILABLE_DIAGNOSTICS_NOTE =
  "Security diagnostics endpoint is unavailable on this daemon. Update or restart the local daemon.";

/** Diagnostics run only on loopback; paired E2EE devices never call `/diagnostics/doctor`. */
export function canRunPrivacyDiagnostics(isRemote: boolean): boolean {
  return !isRemote;
}

export function overallBadge(status: DoctorStatus): DoctorBadge {
  switch (status) {
    case "pass":
      return { label: "All checks passed", tone: "local" };
    case "warn":
      return { label: "Warnings", tone: "ask" };
    case "fail":
      return { label: "Action needed", tone: "danger" };
  }
}

export function checkBadge(status: DoctorStatus): DoctorBadge {
  switch (status) {
    case "pass":
      return { label: "Pass", tone: "local" };
    case "warn":
      return { label: "Warn", tone: "ask" };
    case "fail":
      return { label: "Fail", tone: "danger" };
  }
}

export function formatDoctorSummaryLine(summary: DoctorSummary): string {
  const parts: string[] = [`${summary.pass} passed`];
  if (summary.warn > 0) {
    parts.push(`${summary.warn} ${summary.warn === 1 ? "warning" : "warnings"}`);
  }
  if (summary.fail > 0) {
    parts.push(`${summary.fail} failed`);
  }
  return parts.join(", ");
}

export function formatDoctorJson(report: DoctorReport): string {
  return JSON.stringify(report, null, 2);
}

export function showRemediation(check: DoctorCheck): boolean {
  return check.status !== "pass" && Boolean(check.remediation && check.remediation.trim().length > 0);
}

/** Extracts a safe, concise user-facing error message from an API failure. */
export function doctorErrorMessage(err: unknown): string {
  if (err && typeof err === "object") {
    const status = (err as { status?: unknown }).status;
    if (status === 403) {
      return REMOTE_DIAGNOSTICS_NOTE;
    }
    if (status === 404) {
      return UNAVAILABLE_DIAGNOSTICS_NOTE;
    }
    const msg = (err as { message?: unknown }).message;
    if (typeof msg === "string" && msg.trim().length > 0) {
      return msg.trim();
    }
  }
  if (typeof err === "string" && err.trim().length > 0) {
    return err.trim();
  }
  return "Could not run security self-audit.";
}

export interface DoctorViewState {
  running: boolean;
  report: DoctorReport | null;
  error: string | null;
}

export const INITIAL_DOCTOR_STATE: DoctorViewState = {
  running: false,
  report: null,
  error: null,
};

/** Executes a doctor fetch and returns the next deterministic UI state. */
export async function fetchDoctorState(
  prev: DoctorViewState,
  fetcher: () => Promise<DoctorReport>,
): Promise<DoctorViewState> {
  try {
    const report = await fetcher();
    return {
      running: false,
      report,
      error: null,
    };
  } catch (err) {
    return {
      running: false,
      report: prev.report,
      error: doctorErrorMessage(err),
    };
  }
}
