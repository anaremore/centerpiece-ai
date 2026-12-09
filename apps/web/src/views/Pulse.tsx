import { Check, ChevronDown, Clock, MessageSquare, Moon, Play, Plus, Sun, Sunrise, Trash2, X } from "lucide-react";
import { type FormEvent, useState } from "react";
import type { ViewId } from "../App";
import type { SettingsTab } from "../hooks";
import {
  api,
  type Approval,
  type ApprovalConsentRequired,
  type ApprovalExecuted,
  type CloudProfileHealth,
  type Domain,
  DOMAINS,
  type EffectClass,
  type Insight,
  type JobAction,
  type JobRun,
  type JobRunOutcome,
  type McpTool,
  type ScheduledJob,
  type ScheduleRunResult,
  type TriggerSpec,
} from "../api";
import { type Column, DataTable, MetricCard, Section, Timeline } from "../components";
import { useRemote } from "../relay/remote";
import { CloudPoolStrip } from "../components/failover";
import {
  Badge,
  Button,
  DomainBadge,
  DomainSelect,
  ErrorNote,
  Input,
  Select,
  Skeleton,
  type Tone,
  TrustBadge,
} from "../components/ui";
import { message, optimistic, useAction, useResource, useSecondsLeft } from "../hooks";
import { formatDate, humanize } from "../labels";
import { HOUR_SNOOZE_MINUTES, isActiveInsight, minutesUntilTomorrowMorning } from "./insightModel";

const severityTone: Record<Insight["severity"], Tone> = {
  info: "neutral",
  warning: "ask",
  urgent: "danger",
};

// Issue #82: colour marks only what needs a decision (amber) or went wrong (red); a tool that just
// reads, or a run that just worked, stays neutral.
const effectTone: Record<EffectClass, Tone> = {
  read_only: "neutral",
  low_risk_local: "neutral",
  // Issue #26b (#26a Note 6): small actions on an external service, like pausing Spotify.
  low_risk: "neutral",
  mutating: "ask",
};

const runOutcomeTone: Record<JobRunOutcome, Tone> = {
  succeeded: "neutral",
  failed: "danger",
  skipped_stale: "neutral",
  approval_queued: "ask",
};

const COUNT_LIMIT = 100;

/** Counts come from lists that the daemon cuts off at a limit. */
function count(items: unknown[] | undefined) {
  if (!items) return undefined;
  return items.length >= COUNT_LIMIT ? `${COUNT_LIMIT}+` : items.length;
}

function formatCountdown(seconds: number): string {
  if (seconds <= 0) return "Expired";
  const mins = Math.floor(seconds / 60);
  const secs = seconds % 60;
  return mins > 0 ? `${mins}m ${secs}s` : `${secs}s`;
}

function formatTrigger(trigger: TriggerSpec): string {
  switch (trigger.kind) {
    case "interval": {
      if (trigger.every_secs % 3600 === 0) return `Every ${trigger.every_secs / 3600}h`;
      if (trigger.every_secs % 60 === 0) return `Every ${trigger.every_secs / 60}m`;
      return `Every ${trigger.every_secs}s`;
    }
    case "wall_clock": {
      const hh = String(trigger.hour).padStart(2, "0");
      const mm = String(trigger.minute).padStart(2, "0");
      const days = trigger.weekdays.length === 0 ? "Daily" : `${trigger.weekdays.length}d/wk`;
      return `${days} at ${hh}:${mm} (${trigger.timezone})`;
    }
    case "once":
      return `Once at ${formatDate(trigger.run_at)}`;
    case "idle_maintenance":
      return `When idle (every ${Math.round(trigger.min_interval_secs / 60)}m)`;
  }
}

function defaultTimezone(): string {
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC";
  } catch {
    return "UTC";
  }
}

/** One-click daily briefings (Issue #22). The name and prompt identify the schedule. */
interface BriefingPreset {
  name: string;
  hour: number;
  minute: number;
  prompt: string;
  domains: Domain[];
  covers: string;
  icon: typeof Sun;
}

const BRIEFINGS: BriefingPreset[] = [
  {
    name: "Morning Briefing",
    hour: 7,
    minute: 30,
    prompt:
      "Give me a concise morning briefing covering today's calendar, open/overdue tasks, and recent emails.",
    domains: ["calendar", "tasks", "email"],
    covers: "Today's calendar, open and overdue tasks, recent email",
    icon: Sun,
  },
  {
    name: "Evening Recap",
    hour: 20,
    minute: 30,
    prompt:
      "Give me a concise evening recap covering today's spending/balances, completed or overdue tasks, and tomorrow's calendar.",
    domains: ["finance", "tasks", "calendar"],
    covers: "Spending and balances, tasks, tomorrow's calendar",
    icon: Moon,
  },
];

function briefingJob(jobs: ScheduledJob[] | undefined, preset: BriefingPreset) {
  return jobs?.find(
    (job) =>
      job.name === preset.name &&
      job.action.kind === "custom_prompt" &&
      job.action.prompt === preset.prompt,
  );
}

/** `7:30 AM` in the browser's locale. */
function clockLabel(hour: number, minute: number): string {
  return new Date(2000, 0, 1, hour, minute).toLocaleTimeString([], {
    hour: "numeric",
    minute: "2-digit",
  });
}

export function Pulse({
  open,
  openThread,
}: {
  open: (view: ViewId, tab?: SettingsTab) => void;
  /** Issue #64: opens `/chat/<id>`, which Chat opens whether or not it has mounted yet. */
  openThread: (threadId: string) => void;
}) {
  const pulse = useResource(api.pulse, "", "pulse");
  const schedules = useResource(api.listSchedules);
  const [insightError, setInsightError] = useState<string>();
  const [insightNote, setInsightNote] = useState<string>();
  const tasks = useResource(
    () => api.tasks({ status: "open", limit: COUNT_LIMIT }),
    "",
    "pulse-open-tasks",
  );
  const memories = useResource(() => api.memories({ limit: COUNT_LIMIT }), "", "pulse-memories");
  const policy = useResource(api.policy, "", "policy");

  const policies = policy.data?.domain_policies;
  const local = DOMAINS.filter((domain) => policies?.[domain] === "local_only").length;
  const cloudModel = pulse.data?.cloud_model;
  const now = Date.now();
  const activeInsights = pulse.data?.insights.filter((insight) => isActiveInsight(insight, now));

  /**
   * Issue #69: hides the insight at once (acknowledged or snoozed); it comes back with an error
   * if the daemon refuses.
   */
  function settleInsight(id: string, change: Partial<Insight>, commit: () => Promise<unknown>) {
    const before = pulse.data?.insights.find((insight) => insight.id === id);
    if (!before) return;
    const set = (value: Partial<Insight>) => (current: typeof pulse.data) =>
      current && {
        ...current,
        insights: current.insights.map((insight) =>
          insight.id === id ? { ...insight, ...value } : insight,
        ),
      };
    const restore = (current: typeof pulse.data) =>
      current && {
        ...current,
        insights: current.insights.map((insight) => (insight.id === id ? before : insight)),
      };
    setInsightError(undefined);
    setInsightNote(undefined);
    optimistic(pulse.mutate, set(change), restore, commit).catch((cause) =>
      setInsightError(message(cause)),
    );
  }

  /** Acknowledges the insight and completes the task it is about, if any. */
  function markDone(id: string) {
    settleInsight(id, { acknowledged: true }, async () => {
      if ((await api.completeInsight(id)).task_completed) {
        setInsightNote("Done, and its task is marked done too.");
        void tasks.reload();
      }
    });
  }

  /** Issue #72: dismisses the insight; three in a row of one rule move that rule to Pulse only. */
  function dismiss(id: string) {
    settleInsight(id, { acknowledged: true }, async () => {
      await api.dismissInsight(id);
      // The fatigue guard may have just demoted the rule: show its undo.
      void pulse.reload();
    });
  }

  /** Issue #72: undoes the fatigue guard's demotion of a rule. */
  function undoDemotion(ruleId: string) {
    setInsightError(undefined);
    api.undoNotificationFatigue(ruleId).then(
      () => void pulse.reload(),
      (cause) => setInsightError(message(cause)),
    );
  }

  function snooze(id: string, minutes: number) {
    const until = new Date(Date.now() + minutes * 60_000).toISOString();
    settleInsight(id, { snoozed_until: until }, () => api.snoozeInsight(id, minutes));
  }

  return (
    <>
      <h1 className="text-2xl font-semibold tracking-tight">Pulse</h1>
      <ErrorNote>
        {insightError ?? pulse.error ?? tasks.error ?? memories.error ?? policy.error}
      </ErrorNote>
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <MetricCard
          label="Privacy mode"
          value={pulse.data && (cloudModel ? "Hybrid" : "All local")}
          tone={pulse.data && (cloudModel ? "cloud" : "local")}
          detail={
            cloudModel
              ? policies && `${local} of ${DOMAINS.length} domains never leave`
              : pulse.data && "No cloud model configured"
          }
          onOpen={() => open("settings", "privacy")}
        />
        <MetricCard
          label="Paired devices"
          value={pulse.data?.active_devices}
          onOpen={() => open("settings", "devices")}
        />
        <MetricCard label="Open tasks" value={count(tasks.data)} onOpen={() => open("memory")} />
        <MetricCard label="Memories" value={count(memories.data)} onOpen={() => open("memory")} />
      </div>
      {pulse.data && pulse.data.cloud_health.length > 0 && (
        <CloudPoolSection
          health={pulse.data.cloud_health}
          openUsage={() => open("settings", "usage")}
          onChange={(health) => {
            if (!health) {
              void pulse.reload();
              return;
            }
            pulse.setData((current) => current && { ...current, cloud_health: health });
          }}
        />
      )}
      <DailyBriefings
        schedules={schedules}
        openThread={openThread}
      />
      <PendingApprovals />
      <ProfileSection />
      <Section title="Insights">
        {insightNote && (
          <p role="status" className="text-sm text-muted">
            {insightNote}
          </p>
        )}
        {pulse.data?.demoted_rules?.map((rule) => (
          <p key={rule.rule_id} role="status" className="flex flex-wrap items-center gap-2 text-sm text-muted">
            {rule.name} no longer notifies after you dismissed it 3 times in a row. It stays in Pulse.
            <Button look="ghost" onClick={() => undoDemotion(rule.rule_id)}>
              Undo
            </Button>
            <Button look="ghost" onClick={() => open("settings", "notifications")}>
              Notification settings
            </Button>
          </p>
        ))}
        <Timeline
          label="Insights"
          items={activeInsights?.map((insight) => ({
            id: insight.id,
            title: insight.title,
            body: insight.body,
            at: insight.created_at,
            tone: severityTone[insight.severity],
            badges: (
              <>
                <DomainBadge domain={insight.domain} />
                <TrustBadge trust={insight.trust} />
              </>
            ),
            actions: (
              <>
                <Button look="ghost" onClick={() => markDone(insight.id)}>
                  <Check aria-hidden className="size-3.5" />
                  Mark done
                </Button>
                <Button look="ghost" onClick={() => snooze(insight.id, HOUR_SNOOZE_MINUTES)}>
                  <Clock aria-hidden className="size-3.5" />
                  Snooze 1h
                </Button>
                <Button
                  look="ghost"
                  onClick={() => snooze(insight.id, minutesUntilTomorrowMorning(new Date()))}
                >
                  <Sunrise aria-hidden className="size-3.5" />
                  Tomorrow
                </Button>
                <Button look="ghost" onClick={() => dismiss(insight.id)}>
                  <X aria-hidden className="size-3.5" />
                  Dismiss
                </Button>
              </>
            ),
          }))}
          empty="Nothing needs your attention. Briefings and reminders will show up here."
        />
      </Section>
      <SchedulesSection schedules={schedules} />
      <ConnectedToolsSection />
    </>
  );
}

/**
 * Cloud & Local Pool Status (Issue #12c): which cloud profile answers next, which are cooling down
 * and until when, and the local model underneath. Only rendered when cloud profiles exist, so a
 * local-only install shows nothing here.
 */
function CloudPoolSection({
  health,
  onChange,
  openUsage,
}: {
  health: CloudProfileHealth[];
  onChange: (health?: CloudProfileHealth[]) => void;
  /** Issue #63b: opens Settings › Usage (`/settings?tab=usage`). */
  openUsage: () => void;
}) {
  const local = useResource(api.localModels);
  return (
    <Section
      title="Cloud & Local Pool Status"
      description="Cooldowns are kept in the encrypted vault. If every cloud profile cools down, answers fall back to the local model."
      actions={
        <Button look="ghost" onClick={openUsage}>
          Usage &amp; limits
        </Button>
      }
    >
      <CloudPoolStrip
        health={health}
        localModel={local.data?.default_model}
        onChange={onChange}
      />
    </Section>
  );
}

/**
 * A calm mirror of what the assistant remembers about you (Living System Prompts). Everything here
 * can also be done in the conversation; there is nothing to fill in. Issue #65: paired devices see
 * it too and may archive or remove; approving a suggestion and undo stay on the daemon's machine.
 */
function ProfileSection() {
  const profile = useResource(api.profile);
  const action = useAction();
  const isRemote = useRemote().mode === "remote";
  const data = profile.data;
  if (!data) return null;
  // Suggestions can only be answered on the daemon's machine.
  const proposals = isRemote ? [] : data.proposals;
  const empty = proposals.length === 0 && data.goals.length === 0 && data.style.length === 0;

  function act(change: () => Promise<unknown>) {
    void action.run(async () => {
      try {
        await change();
      } finally {
        await profile.reload();
      }
    });
  }

  return (
    <Section
      title="What I remember"
      description={
        empty
          ? 'Say "Remember my goal: …" or "Keep answers brief" in a chat.'
          : "Goals shape answers only in chats about the same topic."
      }
      actions={
        data.can_undo &&
        !isRemote && (
          <Button look="ghost" disabled={action.busy} onClick={() => act(() => api.undoProfile())}>
            Undo last change
          </Button>
        )
      }
    >
      <ErrorNote>{action.error}</ErrorNote>
      {proposals.map((proposal) => (
        <div key={proposal.id} className="flex flex-wrap items-center gap-2">
          <Badge tone="ask">Suggested</Badge>
          {proposal.kind === "goal" ? <DomainBadge domain={proposal.domain} /> : <Badge>Style</Badge>}
          <span className="min-w-0 flex-1">{proposal.text}</span>
          <Button
            look="ghost"
            disabled={action.busy}
            onClick={() => act(() => api.decideProposal(proposal.id, "approve"))}
          >
            <Check aria-hidden className="size-3.5" />
            Approve
          </Button>
          <Button
            look="ghost"
            disabled={action.busy}
            onClick={() => act(() => api.decideProposal(proposal.id, "dismiss"))}
          >
            <X aria-hidden className="size-3.5" />
            Dismiss
          </Button>
        </div>
      ))}
      {data.goals.map((goal) => (
        <div key={goal.id} className="flex flex-wrap items-center gap-2">
          <DomainBadge domain={goal.domain} />
          <span className="min-w-0 flex-1">{goal.text}</span>
          <Button look="ghost" disabled={action.busy} onClick={() => act(() => api.archiveGoal(goal.id))}>
            Archive
          </Button>
        </div>
      ))}
      {data.style.map((directive) => (
        <div key={directive} className="flex flex-wrap items-center gap-2">
          <Badge>Style</Badge>
          <span className="min-w-0 flex-1 text-muted">{directive}</span>
          <Button look="ghost" disabled={action.busy} onClick={() => act(() => api.removeStyle(directive))}>
            Remove
          </Button>
        </div>
      ))}
    </Section>
  );
}

function PendingApprovals() {
  const approvals = useResource(() => api.listApprovals(undefined, 50));
  const action = useAction();
  const [consents, setConsents] = useState<Record<string, ApprovalConsentRequired>>({});
  const [lastResult, setLastResult] = useState<{ label: string; output: ApprovalExecuted }>();

  const waiting = approvals.data?.filter(
    (item) => item.status === "pending" || item.status === "approved",
  );

  function clearConsent(id: string) {
    setConsents((prev) => {
      if (!(id in prev)) return prev;
      const next = { ...prev };
      delete next[id];
      return next;
    });
  }

  function runExecute(approval: Approval, consentToken?: string) {
    void action.run(async () => {
      try {
        const result = await api.executeApproval(approval.id, consentToken);
        if (result.kind === "consent_required") {
          setConsents((prev) => ({ ...prev, [approval.id]: result }));
        } else {
          clearConsent(approval.id);
          setLastResult({ label: `${approval.server_name} / ${approval.tool_name}`, output: result });
        }
      } catch (err) {
        if (consentToken) clearConsent(approval.id);
        throw err;
      } finally {
        await approvals.reload();
      }
    });
  }

  function approveAndRun(approval: Approval) {
    void action.run(async () => {
      try {
        await api.decideApproval(approval.id, "approved");
        const result = await api.executeApproval(approval.id);
        if (result.kind === "consent_required") {
          setConsents((prev) => ({ ...prev, [approval.id]: result }));
        } else {
          clearConsent(approval.id);
          setLastResult({ label: `${approval.server_name} / ${approval.tool_name}`, output: result });
        }
      } finally {
        await approvals.reload();
      }
    });
  }

  function decide(approval: Approval, decision: "approved" | "rejected") {
    void action.run(async () => {
      try {
        await api.decideApproval(approval.id, decision);
        if (decision === "rejected") clearConsent(approval.id);
      } finally {
        await approvals.reload();
      }
    });
  }

  return (
    <Section
      title="Pending Approvals"
      description={
        waiting && waiting.length > 0
          ? `${waiting.length} tool call${waiting.length === 1 ? "" : "s"} waiting for your decision.`
          : "Mutating tool calls pause here until you approve them."
      }
    >
      <ErrorNote>{action.error ?? approvals.error}</ErrorNote>
      {lastResult && (
        <div className="flex items-start justify-between gap-3 rounded-xl border border-line bg-panel p-3 text-sm">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <Badge tone={lastResult.output.is_error ? "danger" : "neutral"}>
                {lastResult.output.is_error ? "Tool error" : "Executed"}
              </Badge>
              <span className="font-medium">{lastResult.label}</span>
            </div>
            {lastResult.output.text && (
              <p className="mt-1 text-xs whitespace-pre-wrap text-muted wrap-anywhere">
                {lastResult.output.text}
              </p>
            )}
          </div>
          <Button look="ghost" aria-label="Dismiss result" onClick={() => setLastResult(undefined)}>
            <X aria-hidden className="size-4" />
          </Button>
        </div>
      )}
      {!waiting && <Skeleton className="h-20" label="Loading approvals" />}
      {waiting?.length === 0 && (
        <p className="rounded-xl border border-line bg-panel px-4 py-6 text-center text-muted">
          No pending approvals.
        </p>
      )}
      {waiting && waiting.length > 0 && (
        <div className="flex flex-col gap-3">
          {waiting.map((approval) => (
            <ApprovalCard
              key={approval.id}
              approval={approval}
              consent={consents[approval.id]}
              busy={action.busy}
              onApproveAndRun={() => approveAndRun(approval)}
              onApprove={() => decide(approval, "approved")}
              onReject={() => decide(approval, "rejected")}
              onRun={() => runExecute(approval)}
              onAllowCloud={(token) => runExecute(approval, token)}
              onCancelConsent={() => clearConsent(approval.id)}
            />
          ))}
        </div>
      )}
    </Section>
  );
}

function ApprovalCard({
  approval,
  consent,
  busy,
  onApproveAndRun,
  onApprove,
  onReject,
  onRun,
  onAllowCloud,
  onCancelConsent,
}: {
  approval: Approval;
  consent?: ApprovalConsentRequired;
  busy: boolean;
  onApproveAndRun: () => void;
  onApprove: () => void;
  onReject: () => void;
  onRun: () => void;
  onAllowCloud: (token: string) => void;
  onCancelConsent: () => void;
}) {
  const secondsLeft = useSecondsLeft(approval.expires_at);
  const expired = secondsLeft === 0;

  // Issue #82: the amber hairline says "waiting on you" and goes once the card has expired. The
  // tool's name is neutral: it may run on this machine, so it must not wear the cloud's blue.
  return (
    <article
      className={`flex flex-col gap-3 rounded-xl border bg-panel p-4 ${expired ? "border-line" : "border-ask/40"}`}
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-1.5">
          <Badge className="font-mono">
            {approval.server_name} / {approval.tool_name}
          </Badge>
          {approval.status === "approved" && (
            <Badge>
              <Check aria-hidden className="size-3" />
              Approved
            </Badge>
          )}
          {approval.domains?.map((domain) => (
            <DomainBadge key={domain} domain={domain} />
          ))}
          <TrustBadge trust={approval.trust} escalate={!expired} />
        </div>
        <span className="text-xs text-muted tabular-nums">
          {expired ? "Expired" : `Expires in ${formatCountdown(secondsLeft)}`}
        </span>
      </div>
      <pre className="overflow-x-auto rounded-lg bg-raised p-2.5 font-mono text-xs whitespace-pre-wrap break-words">
        {approval.human_diff}
      </pre>
      {/* Reject sits apart from the approvals: last in the stack on phones, far left from `sm` up. */}
      <div className="flex flex-col-reverse gap-3 sm:flex-row sm:justify-between">
        {approval.status === "pending" ? (
          <>
            <Button look="danger" disabled={busy || expired} onClick={onReject}>
              <X aria-hidden className="size-3.5" />
              Reject
            </Button>
            <div className="flex flex-col-reverse gap-3 sm:flex-row sm:gap-2">
              <Button disabled={busy || expired} onClick={onApprove}>
                <Check aria-hidden className="size-3.5" />
                Approve
              </Button>
              <Button look="primary" disabled={busy || expired} onClick={onApproveAndRun}>
                <Play aria-hidden className="size-3.5" />
                Approve &amp; Run
              </Button>
            </div>
          </>
        ) : (
          <Button look="primary" disabled={busy || expired} onClick={onRun}>
            <Play aria-hidden className="size-3.5" />
            Run
          </Button>
        )}
      </div>
      {consent && (
        <ApprovalConsentBox
          consent={consent}
          busy={busy}
          onAllow={() => onAllowCloud(consent.consent_token)}
          onCancel={onCancelConsent}
        />
      )}
    </article>
  );
}

function ApprovalConsentBox({
  consent,
  busy,
  onAllow,
  onCancel,
}: {
  consent: ApprovalConsentRequired;
  busy: boolean;
  onAllow: () => void;
  onCancel: () => void;
}) {
  const left = useSecondsLeft(consent.expires_at);
  return (
    <div className="flex flex-col gap-2 rounded-lg border border-ask/40 bg-raised p-3 text-sm">
      <p className="font-medium">{consent.message}</p>
      <div className="flex flex-wrap items-center gap-1.5">
        {consent.domains.map((domain) => (
          <DomainBadge key={domain} domain={domain} />
        ))}
        <TrustBadge trust={consent.trust} escalate={left !== 0} />
        <span className="text-xs text-muted tabular-nums">
          {left === 0 ? "Consent expired" : `Expires in ${left} s`}
        </span>
      </div>
      <div className="flex flex-wrap gap-2">
        <Button look="primary" disabled={busy || left === 0} onClick={onAllow}>
          Allow Cloud Once
        </Button>
        <Button look="ghost" disabled={busy} onClick={onCancel}>
          Cancel
        </Button>
      </div>
    </div>
  );
}

type Schedules = ReturnType<typeof useResource<ScheduledJob[]>>;

/**
 * Morning Briefing and Evening Recap in one click (Issue #22): daily, at a fixed local time in the
 * browser's timezone, local-only unless edited below. "Run now" shows a full briefing at once, with
 * its cards, in a new chat.
 */
function DailyBriefings({
  schedules,
  openThread,
}: {
  schedules: Schedules;
  openThread: (threadId: string) => void;
}) {
  const isRemote = useRemote().mode === "remote";
  const action = useAction();
  const [runs, setRuns] = useState<Record<string, ScheduleRunResult>>({});
  const [running, setRunning] = useState<string>();
  // The latest chat of each briefing, so "Open in Chat" survives a reload.
  const threads = useResource(api.threads, "", "pulse-briefing-threads");

  function lastThread(preset: BriefingPreset): string | undefined {
    const ran = runs[preset.name]?.thread_id;
    if (ran) return ran;
    return threads.data?.find((thread) => thread.title === preset.name)?.id;
  }

  /** The preset's schedule, created (paused unless `enabled`) if there is none yet. */
  async function ensure(preset: BriefingPreset, enabled: boolean): Promise<ScheduledJob> {
    const existing = briefingJob(schedules.data, preset);
    if (existing) return existing;
    return api.createSchedule({
      name: preset.name,
      trigger: {
        kind: "wall_clock",
        hour: preset.hour,
        minute: preset.minute,
        weekdays: [],
        timezone: defaultTimezone(),
      },
      action: { kind: "custom_prompt", prompt: preset.prompt, domains: preset.domains },
      enabled,
      allow_cloud: false,
    });
  }

  function toggle(preset: BriefingPreset) {
    void action.run(async () => {
      const job = briefingJob(schedules.data, preset);
      if (job) {
        await api.createSchedule({
          id: job.id,
          name: job.name,
          trigger: job.trigger,
          misfire_policy: job.misfire_policy,
          action: job.action,
          enabled: !job.status.enabled,
          allow_cloud: job.allow_cloud,
        });
      } else {
        await ensure(preset, true);
      }
      await schedules.reload();
    });
  }

  function runNow(preset: BriefingPreset) {
    setRunning(preset.name);
    void action.run(async () => {
      try {
        const job = await ensure(preset, false);
        const result = await api.runSchedule(job.id);
        setRuns((prev) => ({ ...prev, [preset.name]: result }));
      } finally {
        setRunning(undefined);
        await Promise.all([schedules.reload(), threads.reload()]);
      }
    });
  }

  return (
    <Section
      title="Daily Briefings"
      description={`Delivered as a chat, on this device's clock (${defaultTimezone()}). Answered locally.`}
    >
      <ErrorNote>{action.error}</ErrorNote>
      <div className="grid gap-3 md:grid-cols-2">
        {BRIEFINGS.map((preset) => {
          const job = briefingJob(schedules.data, preset);
          const enabled = job?.status.enabled ?? false;
          const result = runs[preset.name];
          const threadId = lastThread(preset);
          const Icon = preset.icon;
          return (
            <article
              key={preset.name}
              className="flex flex-col gap-3 rounded-xl border border-line bg-panel p-4"
            >
              <div className="flex items-start justify-between gap-3">
                <div className="flex min-w-0 items-start gap-3">
                  <Icon aria-hidden className="mt-0.5 size-4 shrink-0 text-muted" />
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="font-medium">{preset.name}</span>
                      <Badge>
                        {enabled ? "On" : job ? "Paused" : "Off"}
                      </Badge>
                    </div>
                    <p className="mt-1 text-xs text-muted">
                      Daily at {clockLabel(preset.hour, preset.minute)} · {preset.covers}
                    </p>
                  </div>
                </div>
              </div>
              {result && (
                <p className="text-xs text-muted">
                  <Badge tone={runOutcomeTone[result.run.outcome]}>
                    {humanize(result.run.outcome)}
                  </Badge>{" "}
                  {result.run.error ?? (result.thread_id ? "Your briefing is ready." : result.run.summary)}
                </p>
              )}
              <div className="flex flex-wrap items-center gap-2">
                {!isRemote && (
                  <Button
                    look={enabled ? "secondary" : "primary"}
                    disabled={action.busy || !schedules.data}
                    onClick={() => toggle(preset)}
                  >
                    {enabled ? "Pause" : "Enable"}
                  </Button>
                )}
                <Button
                  disabled={action.busy || !schedules.data || (isRemote && !job)}
                  onClick={() => runNow(preset)}
                >
                  <Play aria-hidden className="size-3.5" />
                  {running === preset.name ? "Running…" : "Run now"}
                </Button>
                {threadId && (
                  <Button look="ghost" onClick={() => openThread(threadId)}>
                    <MessageSquare aria-hidden className="size-3.5" />
                    Open in Chat
                  </Button>
                )}
                {isRemote && !job && (
                  <span className="text-xs text-muted">Enable on your home machine</span>
                )}
              </div>
            </article>
          );
        })}
      </div>
    </Section>
  );
}

/** The actions the form can create. Reminders, local prompts and tool calls (Issue #101) are made
 * from a chat, which checks them; here they are only listed, paused and resumed. */
type ActionKind = Extract<
  JobAction["kind"],
  "morning_briefing" | "weekly_review" | "heartbeat_sweep" | "consolidate_memories" | "custom_prompt"
>;
type TriggerKind = "interval" | "wall_clock";

function SchedulesSection({ schedules }: { schedules: Schedules }) {
  const action = useAction();
  const [showForm, setShowForm] = useState(false);
  const [name, setName] = useState("");
  const [triggerKind, setTriggerKind] = useState<TriggerKind>("interval");
  const [everyMins, setEveryMins] = useState("60");
  const [wallTime, setWallTime] = useState("08:00");
  const [timezone, setTimezone] = useState(defaultTimezone);
  const [actionKind, setActionKind] = useState<ActionKind>("morning_briefing");
  const [prompt, setPrompt] = useState("");
  const [domain, setDomain] = useState<Domain>("notes");
  const [allowCloud, setAllowCloud] = useState(false);
  const [openRunsId, setOpenRunsId] = useState<string>();

  const activeCount = schedules.data?.filter((job) => job.status.enabled).length ?? 0;

  function onSubmit(event: FormEvent) {
    event.preventDefault();
    const trimmed = name.trim();
    if (!trimmed) return;

    let trigger: TriggerSpec;
    if (triggerKind === "interval") {
      const mins = Math.max(1, Number.parseInt(everyMins, 10) || 1);
      trigger = { kind: "interval", every_secs: mins * 60 };
    } else {
      const [hStr, mStr] = wallTime.split(":");
      const hour = Math.min(23, Math.max(0, Number.parseInt(hStr ?? "8", 10) || 0));
      const minute = Math.min(59, Math.max(0, Number.parseInt(mStr ?? "0", 10) || 0));
      trigger = {
        kind: "wall_clock",
        hour,
        minute,
        weekdays: [],
        timezone: timezone.trim() || "UTC",
      };
    }

    const jobAction: JobAction =
      actionKind === "custom_prompt"
        ? { kind: "custom_prompt", prompt: prompt.trim(), domains: [domain] }
        : { kind: actionKind };

    void action.run(async () => {
      await api.createSchedule({
        name: trimmed,
        trigger,
        action: jobAction,
        enabled: true,
        allow_cloud: allowCloud,
      });
      setName("");
      setPrompt("");
      setAllowCloud(false);
      setShowForm(false);
      await schedules.reload();
    });
  }

  /** Issue #101: the dedicated routes, so pausing works on a paired device too and switching a
   * schedule on or off never re-saves (and re-validates) what it does. */
  function toggleJob(job: ScheduledJob) {
    void action.run(async () => {
      if (job.status.enabled) {
        await api.pauseSchedule(job.id);
      } else {
        await api.resumeSchedule(job.id);
      }
      await schedules.reload();
    });
  }

  function removeJob(id: string) {
    void action.run(async () => {
      await api.deleteSchedule(id);
      if (openRunsId === id) setOpenRunsId(undefined);
      await schedules.reload();
    });
  }

  return (
    <Section
      title="Schedules"
      description={
        schedules.data
          ? `${activeCount} active of ${schedules.data.length} recurring job${schedules.data.length === 1 ? "" : "s"}.`
          : "Recurring local-first jobs."
      }
      actions={
        <Button onClick={() => setShowForm((open) => !open)}>
          {showForm ? (
            <>
              <X aria-hidden className="size-4" />
              Cancel
            </>
          ) : (
            <>
              <Plus aria-hidden className="size-4" />
              New schedule
            </>
          )}
        </Button>
      }
    >
      <ErrorNote>{action.error ?? schedules.error}</ErrorNote>
      {showForm && (
        <form
          onSubmit={onSubmit}
          className="flex flex-col gap-3 rounded-xl border border-line bg-panel p-4"
        >
          <div className="grid gap-3 sm:grid-cols-2">
            <label className="flex flex-col gap-1 text-xs text-muted">
              Name
              <Input
                required
                placeholder="Morning briefing"
                value={name}
                onChange={(event) => setName(event.target.value)}
              />
            </label>
            <label className="flex flex-col gap-1 text-xs text-muted">
              Action
              <Select
                value={actionKind}
                onChange={(event) => setActionKind(event.target.value as ActionKind)}
              >
                <option value="morning_briefing">Morning briefing</option>
                <option value="weekly_review">Weekly review</option>
                <option value="heartbeat_sweep">Heartbeat sweep</option>
                <option value="consolidate_memories">Consolidate memories</option>
                <option value="custom_prompt">Custom prompt</option>
              </Select>
            </label>
          </div>
          {actionKind === "custom_prompt" && (
            <div className="grid gap-3 sm:grid-cols-[1fr_auto]">
              <label className="flex flex-col gap-1 text-xs text-muted">
                Prompt
                <Input
                  required
                  placeholder="Summarize unread items from today"
                  value={prompt}
                  onChange={(event) => setPrompt(event.target.value)}
                />
              </label>
              <label className="flex flex-col gap-1 text-xs text-muted">
                Domain
                <DomainSelect label="Prompt domain" value={domain} onChange={setDomain} />
              </label>
            </div>
          )}
          <div className="grid gap-3 sm:grid-cols-3">
            <label className="flex flex-col gap-1 text-xs text-muted">
              Trigger
              <Select
                value={triggerKind}
                onChange={(event) => setTriggerKind(event.target.value as TriggerKind)}
              >
                <option value="interval">Interval</option>
                <option value="wall_clock">Daily wall-clock</option>
              </Select>
            </label>
            {triggerKind === "interval" ? (
              <label className="flex flex-col gap-1 text-xs text-muted">
                Every (minutes)
                <Input
                  type="number"
                  min={1}
                  required
                  value={everyMins}
                  onChange={(event) => setEveryMins(event.target.value)}
                />
              </label>
            ) : (
              <>
                <label className="flex flex-col gap-1 text-xs text-muted">
                  Time (daily)
                  <Input
                    type="time"
                    required
                    value={wallTime}
                    onChange={(event) => setWallTime(event.target.value)}
                  />
                </label>
                <label className="flex flex-col gap-1 text-xs text-muted">
                  Timezone
                  <Input
                    required
                    placeholder="UTC"
                    value={timezone}
                    onChange={(event) => setTimezone(event.target.value)}
                  />
                </label>
              </>
            )}
          </div>
          <div className="flex flex-wrap items-center justify-between gap-3">
            <label className="flex items-center gap-2 text-sm">
              <input
                type="checkbox"
                className="size-4 accent-cloud"
                checked={allowCloud}
                onChange={(event) => setAllowCloud(event.target.checked)}
              />
              <span>Allow cloud model (if privacy policy permits)</span>
            </label>
            <Button type="submit" look="primary" disabled={action.busy}>
              Create schedule
            </Button>
          </div>
        </form>
      )}
      {!schedules.data && <Skeleton className="h-20" label="Loading schedules" />}
      {schedules.data?.length === 0 && (
        <p className="rounded-xl border border-line bg-panel px-4 py-6 text-center text-muted">
          No schedules configured yet.
        </p>
      )}
      {schedules.data && schedules.data.length > 0 && (
        <div className="flex flex-col gap-2">
          {schedules.data.map((job) => {
            const expanded = openRunsId === job.id;
            return (
              <div
                key={job.id}
                className="flex flex-col gap-2 rounded-xl border border-line bg-panel p-4"
              >
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="font-medium">{job.name}</span>
                      {/* Issue #82: silence by default. Running and local say nothing; a
                          paused job and one allowed to use the cloud say so. */}
                      {!job.status.enabled && <Badge>Paused</Badge>}
                      <Badge>{humanize(job.action.kind)}</Badge>
                      {job.allow_cloud && <Badge tone="cloud">Cloud</Badge>}
                    </div>
                    <p className="mt-1 text-xs text-muted">
                      {formatTrigger(job.trigger)}
                      {job.status.next_run_at && ` · Next: ${formatDate(job.status.next_run_at)}`}
                      {job.status.last_run_at &&
                        ` · Last: ${formatDate(job.status.last_run_at)}${job.status.last_outcome ? ` (${job.status.last_outcome})` : ""}`}
                    </p>
                  </div>
                  <div className="flex flex-wrap gap-2">
                    <Button disabled={action.busy} onClick={() => toggleJob(job)}>
                      {job.status.enabled ? "Pause" : "Enable"}
                    </Button>
                    <Button
                      look="ghost"
                      aria-expanded={expanded}
                      aria-controls={`runs-${job.id}`}
                      onClick={() => setOpenRunsId(expanded ? undefined : job.id)}
                    >
                      Runs
                      <ChevronDown
                        aria-hidden
                        className={`size-3.5 transition-transform duration-150 ${expanded ? "rotate-180" : ""}`}
                      />
                    </Button>
                    <Button
                      look="danger"
                      aria-label={`Delete ${job.name}`}
                      disabled={action.busy}
                      onClick={() => removeJob(job.id)}
                    >
                      <Trash2 aria-hidden className="size-3.5" />
                    </Button>
                  </div>
                </div>
                {expanded && (
                  <div id={`runs-${job.id}`} className="border-t border-line pt-2">
                    <ScheduleRunsList jobId={job.id} />
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </Section>
  );
}

function ScheduleRunsList({ jobId }: { jobId: string }) {
  const runs = useResource(() => api.listScheduleRuns(jobId, 10), jobId);
  if (runs.error) return <ErrorNote>{runs.error}</ErrorNote>;
  if (!runs.data) return <p className="text-xs text-muted">Loading runs…</p>;
  if (runs.data.length === 0) return <p className="text-xs text-muted">No runs recorded yet.</p>;
  return (
    <ul className="mt-1 flex flex-col gap-1.5 border-t border-line pt-2 text-xs">
      {runs.data.map((run: JobRun) => (
        <li key={run.id} className="flex flex-wrap items-baseline justify-between gap-2">
          <div className="flex flex-wrap items-center gap-2">
            <Badge tone={runOutcomeTone[run.outcome]}>{humanize(run.outcome)}</Badge>
            <span className="text-muted tabular-nums">{formatDate(run.started_at)}</span>
            {run.summary && <span>{run.summary}</span>}
            {run.error && <span className="text-danger">{run.error}</span>}
          </div>
        </li>
      ))}
    </ul>
  );
}

const toolColumns: Column<McpTool>[] = [
  {
    id: "tool",
    header: "Tool",
    grow: true,
    cell: (tool) => (
      <>
        <span className="block font-medium">{tool.name}</span>
        {tool.description && <span className="text-xs text-muted">{tool.description}</span>}
      </>
    ),
  },
  { id: "server", header: "Server", cell: (tool) => tool.server_id },
  {
    id: "effect",
    header: "Effect",
    cell: (tool) => <Badge tone={effectTone[tool.effect]}>{humanize(tool.effect)}</Badge>,
  },
  {
    id: "domain",
    header: "Domain",
    secondary: true,
    cell: (tool) => (tool.domain ? <DomainBadge domain={tool.domain} /> : "—"),
  },
  {
    id: "locality",
    header: "Locality",
    secondary: true,
    cell: (tool) =>
      tool.locality ? (
        <Badge tone={tool.locality === "local_stdio" ? "local" : "cloud"}>
          {tool.locality === "local_stdio" ? "Local" : "Cloud"}
        </Badge>
      ) : (
        "—"
      ),
  },
];

function ConnectedToolsSection() {
  const tools = useResource(api.listMcpTools);
  return (
    <Section
      title="Connected MCP Tools"
      description="Read-only inventory of tools registered with the daemon."
    >
      <ErrorNote>{tools.error}</ErrorNote>
      <DataTable
        label="Connected MCP Tools"
        columns={toolColumns}
        rows={tools.data}
        rowKey={(tool) => `${tool.server_id}:${tool.name}`}
        empty="No MCP tools connected."
      />
    </Section>
  );
}
