import { ArrowUp, Cloud, HardDrive, Lock, Square } from "lucide-react";
import type { ReactNode } from "react";
import type {
  ConsentQuestion,
  EffortSupport,
  LocalModels,
  ReasoningEffort,
  RouteTarget,
  TurnStart,
} from "../../api";
import { Badge, Button, Select } from "../../components/ui";
import { useSecondsLeft } from "../../hooks";
import { domainLabel } from "../../labels";

/** Lets a turn use another installed local model. Hidden while there is nothing to choose. */
export function LocalModelSelect({
  models,
  value,
  onChange,
  hidden,
  wrap,
}: {
  models?: LocalModels;
  value: string;
  onChange: (model: string) => void;
  hidden: boolean;
  /** Issue #94: shown as a labelled 44px field row (the phone's options sheet). */
  wrap?: (select: ReactNode) => ReactNode;
}) {
  const choices = models?.models.filter((model) => model.name !== models.default_model) ?? [];
  if (hidden || !models?.reachable || choices.length === 0) return null;
  const select = (
    <Select
      look={wrap ? "field" : "ghost"}
      aria-label={wrap ? undefined : "Local model"}
      title="Model on this machine, for answers that stay local"
      className={wrap ? "max-w-[60%] font-mono" : "max-w-44 font-mono"}
      value={value}
      onChange={(event) => onChange(event.target.value)}
    >
      <option value="">{models.default_model} (default)</option>
      {choices.map((model) => (
        <option key={model.name} value={model.name}>
          {model.name}
          {model.size_bytes ? ` · ${(model.size_bytes / 1e9).toFixed(1)} GB` : ""}
        </option>
      ))}
    </Select>
  );
  return wrap ? wrap(select) : select;
}

const supportRank: Record<EffortSupport, number> = { none: 0, toggle: 1, levels: 2 };

/** The more controllable of two supports (an `auto` turn may go either way). */
export function richer(a?: EffortSupport, b?: EffortSupport): EffortSupport | undefined {
  if (!a) return b;
  if (!b) return a;
  return supportRank[a] >= supportRank[b] ? a : b;
}

const effortChoices: Record<Exclude<EffortSupport, "none">, [ReasoningEffort, string][]> = {
  toggle: [
    ["auto", "Thinking: auto"],
    ["off", "Thinking: off"],
    ["high", "Thinking: on"],
  ],
  levels: [
    ["auto", "Thinking: auto"],
    ["low", "Thinking: low"],
    ["medium", "Thinking: medium"],
    ["high", "Thinking: high"],
  ],
};

/**
 * How hard the model thinks about the next message. Not there at all for a model whose thinking
 * cannot be controlled. Goes back to `auto` after every message.
 */
export function EffortSelect({
  support,
  value,
  onChange,
  wrap,
}: {
  support?: EffortSupport;
  value: ReasoningEffort;
  onChange: (effort: ReasoningEffort) => void;
  /** Issue #94: shown as a labelled 44px field row (the phone's options sheet). */
  wrap?: (select: ReactNode) => ReactNode;
}) {
  if (!support || support === "none") return null;
  const select = (
    <Select
      look={wrap ? "field" : "ghost"}
      aria-label={wrap ? undefined : "Thinking"}
      className={wrap ? "max-w-[60%]" : ""}
      title="How hard the model thinks about this message"
      value={value}
      onChange={(event) => onChange(event.target.value as ReasoningEffort)}
    >
      {effortChoices[support].map(([choice, label]) => (
        <option key={choice} value={choice}>
          {label}
        </option>
      ))}
    </Select>
  );
  return wrap ? wrap(select) : select;
}

/** Says where this conversation is processed, as decided by the daemon. */
export function PrivacyPill({
  locked,
  start,
  lastModel,
  cloudModel,
  cloudModels,
  target,
  compact = false,
}: {
  locked: boolean;
  start?: TurnStart;
  lastModel?: string | null;
  cloudModel: string | null;
  /** Any of these answering means the cloud answered, whichever profile it was. */
  cloudModels: readonly string[];
  target: RouteTarget;
  /**
   * Inside an `@container` (Quick Chat's narrow window): the secondary text appears only once the
   * container is 520px wide, so the pill never crowds the header at the 420px minimum.
   */
  compact?: boolean;
}) {
  const model = start?.model ?? lastModel;
  const detail = compact ? "hidden @[520px]:inline" : "";
  const badgeClass = compact ? "min-w-0 max-w-full overflow-hidden" : "";
  const cloud = start
    ? start.backend === "cloud"
    : Boolean(lastModel) && (lastModel === cloudModel || cloudModels.includes(lastModel ?? ""));
  let pill: ReactNode;
  if (locked) {
    pill = (
      <Badge tone="local" className={badgeClass}>
        <Lock aria-hidden className="size-3.5 shrink-0" />
        Local
        <span className={`font-normal ${detail}`}>Privacy locked</span>
      </Badge>
    );
  } else if (!model) {
    // Nothing has been decided yet.
    const local = target === "force_local" || !cloudModel;
    pill = (
      <Badge tone={local ? "local" : "neutral"} className={badgeClass}>
        {local ? "Local" : "Local or cloud"}
      </Badge>
    );
  } else {
    const Icon = cloud ? Cloud : HardDrive;
    pill = (
      <Badge tone={cloud ? "cloud" : "local"} className={badgeClass}>
        <Icon aria-hidden className="size-3.5 shrink-0" />
        {cloud ? "Cloud" : "Local"}
        <span className={`min-w-0 max-w-40 truncate font-normal ${compact ? detail : "max-sm:hidden"}`}>
          {model}
        </span>
      </Badge>
    );
  }
  return (
    <span role="status" className={compact ? "min-w-0 max-w-full" : "shrink-0"}>
      {pill}
    </span>
  );
}

export function ConsentCard({
  question,
  onAnswer,
  onCancel,
}: {
  question: ConsentQuestion;
  onAnswer: (allow: boolean) => void;
  onCancel: () => void;
}) {
  const left = useSecondsLeft(question.expires_at);
  const cost = question.est_cost_usd < 0.001 ? "<$0.001" : `~$${question.est_cost_usd.toFixed(3)}`;
  return (
    <section
      aria-label="Permission to use the cloud"
      className="flex flex-col gap-3 rounded-xl border border-ask/50 bg-panel p-4"
    >
      <div>
        <h2 className="font-semibold">
          Send this conversation to {question.cloud_model ?? "the cloud model"}?
        </h2>
        <p className="mt-1 text-muted">
          It touches{" "}
          <strong className="font-medium text-text">
            {question.domains.map((domain) => domainLabel[domain]).join(", ")}
          </strong>
          , which your settings keep here unless you agree. Nothing has been sent yet.
        </p>
        {question.retrieved_count > 0 && (
          <p className="mt-1 text-muted">
            {question.retrieved_count} saved record{question.retrieved_count === 1 ? "" : "s"} from
            this machine would go along with it.
          </p>
        )}
        {question.trust === "untrusted_external" && (
          <p className="mt-1 text-ask">It also contains text from external sources.</p>
        )}
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <Button look="primary" onClick={() => onAnswer(false)}>
          <HardDrive aria-hidden className="size-4" />
          Keep local
        </Button>
        <Button disabled={left === 0} onClick={() => onAnswer(true)}>
          <Cloud aria-hidden className="size-4 text-cloud" />
          Allow cloud once ({cost})
        </Button>
        <Button look="ghost" onClick={onCancel}>
          Edit message
        </Button>
      </div>
      {left === 0 && (
        <p className="text-muted">This question has expired. Edit the message to ask again.</p>
      )}
    </section>
  );
}

/** The round `↑` send button, or `■` stop while an answer streams. */
export function SendButton({
  onStop,
  disabled,
  small = false,
}: {
  onStop?: () => void;
  disabled: boolean;
  small?: boolean;
}) {
  const size = small ? "size-7" : "size-8";
  return onStop ? (
    <button
      key="stop"
      type="button"
      aria-label="Stop"
      onClick={onStop}
      className={`ml-auto inline-flex ${size} shrink-0 items-center justify-center rounded-full border border-line-strong bg-raised text-text transition-colors hover:bg-panel`}
    >
      <Square aria-hidden className="size-3 fill-current" />
    </button>
  ) : (
    <button
      key="send"
      type="submit"
      aria-label="Send"
      disabled={disabled}
      className={`ml-auto inline-flex ${size} shrink-0 items-center justify-center rounded-full bg-text text-bg shadow-xs transition-opacity hover:opacity-90 disabled:cursor-not-allowed disabled:opacity-25`}
    >
      <ArrowUp aria-hidden className={small ? "size-3.5" : "size-4"} strokeWidth={2.5} />
    </button>
  );
}
