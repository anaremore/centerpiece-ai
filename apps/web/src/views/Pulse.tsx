import type { ViewId } from "../App";
import { api, DOMAINS, type Insight } from "../api";
import { MetricCard, Section, Timeline } from "../components";
import { DomainBadge, ErrorNote, type Tone, TrustBadge } from "../components/ui";
import { useResource } from "../hooks";

const severityTone: Record<Insight["severity"], Tone> = {
  info: "neutral",
  warning: "ask",
  urgent: "danger",
};

const COUNT_LIMIT = 100;

/** Counts come from lists that the daemon cuts off at a limit. */
function count(items: unknown[] | undefined) {
  if (!items) return undefined;
  return items.length >= COUNT_LIMIT ? `${COUNT_LIMIT}+` : items.length;
}

export function Pulse({ open }: { open: (view: ViewId) => void }) {
  const pulse = useResource(api.pulse);
  const tasks = useResource(() => api.tasks({ status: "open", limit: COUNT_LIMIT }));
  const memories = useResource(() => api.memories({ limit: COUNT_LIMIT }));
  const policy = useResource(api.policy);

  const policies = policy.data?.domain_policies;
  const local = DOMAINS.filter((domain) => policies?.[domain] === "local_only").length;
  const cloudModel = pulse.data?.cloud_model;

  return (
    <>
      <h1 className="text-2xl font-semibold tracking-tight">Pulse</h1>
      <ErrorNote>{pulse.error ?? tasks.error ?? memories.error ?? policy.error}</ErrorNote>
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
          onOpen={() => open("privacy")}
        />
        <MetricCard
          label="Paired devices"
          value={pulse.data?.active_devices}
          onOpen={() => open("privacy")}
        />
        <MetricCard label="Open tasks" value={count(tasks.data)} onOpen={() => open("memory")} />
        <MetricCard label="Memories" value={count(memories.data)} onOpen={() => open("memory")} />
      </div>
      <Section title="Insights">
        <Timeline
          label="Insights"
          items={pulse.data?.insights.map((insight) => ({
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
          }))}
          empty="Nothing needs your attention. Briefings and reminders will show up here."
        />
      </Section>
    </>
  );
}
