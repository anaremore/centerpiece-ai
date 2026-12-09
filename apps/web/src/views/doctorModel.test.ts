import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import {
  canRunPrivacyDiagnostics,
  checkBadge,
  doctorErrorMessage,
  type DoctorReport,
  fetchDoctorState,
  formatDoctorJson,
  formatDoctorSummaryLine,
  INITIAL_DOCTOR_STATE,
  overallBadge,
  REMOTE_DIAGNOSTICS_NOTE,
  UNAVAILABLE_DIAGNOSTICS_NOTE,
  showRemediation,
} from "./doctorModel.ts";

function sampleReport(overall: "pass" | "warn" | "fail"): DoctorReport {
  return {
    checked_at: "2026-12-09T16:45:00Z",
    summary:
      overall === "pass"
        ? { pass: 6, warn: 0, fail: 0, overall: "pass" }
        : overall === "warn"
          ? { pass: 5, warn: 1, fail: 0, overall: "warn" }
          : { pass: 4, warn: 1, fail: 1, overall: "fail" },
    checks: [
      {
        id: "vault_acl",
        title: "Vault & Key File Permissions",
        status: "pass",
        summary: "Owner-only permissions verified on <data_dir>, <data_dir>/vault.db.",
      },
      {
        id: "ollama_isolation",
        title: "Local LLM Loopback & Remote-Tag Isolation",
        status: overall === "fail" ? "fail" : overall === "warn" ? "warn" : "pass",
        summary:
          overall === "fail"
            ? "Local LLM endpoint is not strictly loopback."
            : overall === "warn"
              ? "Local server is currently unreachable."
              : "Local LLM endpoint is strictly loopback and reachable.",
        ...(overall !== "pass"
          ? { remediation: "Point local_llm_base_url to http://127.0.0.1:11434." }
          : {}),
      },
    ],
  };
}

describe("doctorModel status badges and formatting (Issue #106)", () => {
  it("maps overall and per-check statuses to the expected badges and tones", () => {
    assert.deepEqual(overallBadge("pass"), { label: "All checks passed", tone: "local" });
    assert.deepEqual(overallBadge("warn"), { label: "Warnings", tone: "ask" });
    assert.deepEqual(overallBadge("fail"), { label: "Action needed", tone: "danger" });

    assert.deepEqual(checkBadge("pass"), { label: "Pass", tone: "local" });
    assert.deepEqual(checkBadge("warn"), { label: "Warn", tone: "ask" });
    assert.deepEqual(checkBadge("fail"), { label: "Fail", tone: "danger" });
  });

  it("formats summary counts cleanly for pass, warn, and fail reports", () => {
    assert.equal(formatDoctorSummaryLine({ pass: 6, warn: 0, fail: 0, overall: "pass" }), "6 passed");
    assert.equal(
      formatDoctorSummaryLine({ pass: 5, warn: 1, fail: 0, overall: "warn" }),
      "5 passed, 1 warning",
    );
    assert.equal(
      formatDoctorSummaryLine({ pass: 3, warn: 2, fail: 1, overall: "fail" }),
      "3 passed, 2 warnings, 1 failed",
    );
  });

  it("shows remediation only for non-passing checks with non-empty hints", () => {
    const passCheck = sampleReport("pass").checks[0]!;
    assert.equal(showRemediation(passCheck), false);
    assert.equal(
      showRemediation({ ...passCheck, remediation: "ignored when passing" }),
      false,
    );
    const failCheck = sampleReport("fail").checks[1]!;
    assert.equal(showRemediation(failCheck), true);
    assert.equal(showRemediation({ ...failCheck, remediation: "   " }), false);
  });

  it("serializes report JSON cleanly for clipboard export", () => {
    const report = sampleReport("warn");
    const serialized = formatDoctorJson(report);
    assert.deepEqual(JSON.parse(serialized), report);
  });

  it("disables diagnostics over remote E2EE sessions", () => {
    assert.equal(canRunPrivacyDiagnostics(false), true);
    assert.equal(canRunPrivacyDiagnostics(true), false);
  });
});

describe("fetchDoctorState and API error handling (Issue #106)", () => {
  it("transitions from idle to ready on a successful report", async () => {
    const report = sampleReport("pass");
    const next = await fetchDoctorState(INITIAL_DOCTOR_STATE, async () => report);
    assert.equal(next.running, false);
    assert.equal(next.error, null);
    assert.deepEqual(next.report, report);
  });

  it("maps 403/404 API errors distinctly and preserves prior report on re-run error", async () => {
    assert.equal(doctorErrorMessage({ status: 403, message: "Forbidden" }), REMOTE_DIAGNOSTICS_NOTE);
    assert.equal(
      doctorErrorMessage({ status: 404, message: "Not found" }),
      UNAVAILABLE_DIAGNOSTICS_NOTE,
    );
    assert.equal(doctorErrorMessage(new Error("Daemon offline")), "Daemon offline");
    assert.equal(doctorErrorMessage(null), "Could not run security self-audit.");

    const previous = sampleReport("pass");
    const failed = await fetchDoctorState(
      { running: true, report: previous, error: null },
      async () => {
        throw new Error("Connection refused");
      },
    );
    assert.equal(failed.running, false);
    assert.equal(failed.error, "Connection refused");
    assert.deepEqual(failed.report, previous);
  });
});

describe("PrivacyDiagnosticsCard wiring invariants (Issue #106)", () => {
  const read = (path: string) => readFileSync(new URL(path, import.meta.url), "utf8");

  it("lazy-loads PrivacyDiagnosticsCard from Privacy.tsx and never hardcodes brand names or raw HTML", () => {
    const privacy = read("./Privacy.tsx");
    const card = read("./PrivacyDiagnosticsCard.tsx");
    assert.match(privacy, /lazy\(\(\) =>\s*import\("\.\/PrivacyDiagnosticsCard"\)/u);
    assert.match(privacy, /<PrivacyDiagnosticsCard isRemote=\{isRemote\} \/>/u);
    assert.match(card, /canRunPrivacyDiagnostics\(isRemote\)/u);
    assert.match(card, /api\.diagnosticsDoctor/u);
    assert.doesNotMatch(card, /dangerouslySetInnerHTML/u);
    assert.doesNotMatch(card, /Centerpiece/iu);
    assert.doesNotMatch(read("./doctorModel.ts"), /Centerpiece/iu);
  });
});
