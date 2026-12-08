// Pure logic behind the turn activity pill and the message actions of Chat (Issue #46). No React,
// so `node --test` can check it. Imported only by the lazy Chat chunk.
import type {
  Domain,
  Failover,
  HydratedCard,
  Message,
  PrivacyPolicy,
  ReasoningEffort,
  RecalledItem,
  RouteTarget,
  TurnStart,
} from "../api.ts";
import { splitAttachmentBadges } from "../attachments.ts";
import type { ApprovalPrompt } from "../components/inlineApprovalModel.ts";
import { domainLabel } from "../labels.ts";

/** A tool call the turn made, as far as this view saw it. */
export interface ActivityTool {
  label: string;
  status: string;
}

/**
 * What a turn did behind the scenes. Built from the live turn's `start` event (and what streamed
 * after it) for turns run in this view, and from the stored message alone for older ones, which
 * the daemon keeps no trace of: then only the route is known.
 */
export interface TurnActivity {
  backend: "local" | "cloud" | null;
  model: string | null;
  /** The turn ran locally with local-only data in front of the model (Issue #38). */
  pinnedLocal: boolean;
  /**
   * Issue #58: nothing but the daemon's local day summary (the LifeMap) pinned the turn. Only
   * quiets the pill: `pinnedLocal` stays `true`, and the cloud guards below keep reading it.
   */
  pinnedByAmbient?: boolean;
  domains: Domain[];
  /** Saved memories and records the daemon put in front of the model. */
  retrievedCount: number;
  /** Issue #65: which of them, as the daemon named them (only for turns run in this view). */
  recalled?: RecalledItem[];
  /** Earlier turns of the chat left out of a cloud prompt because they stay on this machine. */
  omittedTurns: number;
  tools: ActivityTool[];
  /** Topics of the cards the daemon built from stored records for the answer (e.g. Smart home). */
  cards: Domain[];
  effort?: Exclude<ReasoningEffort, "auto">;
  effortReason?: string;
  /** The model's thinking, as streamed. Kept in memory for this view only, never stored. */
  reasoning?: string;
  /** The backend switched mid-turn (a cooldown or an outage), to this model. */
  failover?: { from?: string; to: string };
  /**
   * Tool calls the daemon ran for this answer (Issue #50), e.g.
   * `hue__set_room_light(color="purple", room="Office")`, from the reply's `[Action run: …]` lines.
   */
  actions?: string[];
  /** Issue #95: this image turn was auto-routed to a locally installed sibling vision model. */
  visionRouted?: boolean;
}

/** Extra signals that arrived after `start`, for `activityFromTurn`. */
export interface TurnExtras {
  approvals?: ApprovalPrompt[];
  reasoning?: string;
  failover?: Failover;
  cards?: readonly HydratedCard[];
  /** The stored reply's action breadcrumbs (`splitActionBreadcrumbs`). */
  actions?: readonly string[];
}

/** Each card's topic once, in the order shown. */
function cardTopics(cards: readonly HydratedCard[] | undefined): Domain[] {
  return [...new Set((cards ?? []).map((card) => card.domain))];
}

function approvalTool(prompt: ApprovalPrompt): ActivityTool {
  const tool = prompt.tool_name?.trim() || "A tool";
  const server = (prompt.server_id ?? prompt.server_name)?.trim();
  return { label: server ? `${tool} on ${server}` : tool, status: "Asked for your approval" };
}

/** The most recalled items shown, as the daemon bounds them. */
export const MAX_RECALLED_ITEMS = 8;
const RECALLED_KINDS: ReadonlySet<string> = new Set(["memory", "task", "ledger", "health", "capture"]);

/**
 * The recalled items of a `start` event (Issue #65), defensively: well-formed ones only, at most
 * eight, labels on one line of at most 80 characters. `undefined` for none.
 */
export function recalledItems(items: readonly RecalledItem[] | undefined): RecalledItem[] | undefined {
  if (!Array.isArray(items)) return undefined;
  const kept: RecalledItem[] = [];
  for (const item of items) {
    if (kept.length >= MAX_RECALLED_ITEMS) break;
    if (!item || typeof item.label !== "string" || !RECALLED_KINDS.has(item.kind)) continue;
    const label = item.label.split("\n")[0]?.trim().slice(0, 80) ?? "";
    if (!label) continue;
    kept.push({
      id: typeof item.id === "string" && item.id ? item.id : null,
      kind: item.kind,
      label,
      domain: item.domain,
    });
  }
  return kept.length > 0 ? kept : undefined;
}

/** Whether a recalled item can be forgotten from the pill: a memory with its id. */
export function canForget(item: RecalledItem): item is RecalledItem & { id: string } {
  return item.kind === "memory" && typeof item.id === "string" && item.id.length > 0;
}

/** The activity of a turn run in this view. */
export function activityFromTurn(start: TurnStart, extras: TurnExtras = {}): TurnActivity {
  const reasoning = extras.reasoning?.trim();
  const pinnedLocal = Boolean(start.pinned_local ?? start.locked_local);
  return {
    backend: start.backend,
    model: start.model || null,
    pinnedLocal,
    pinnedByAmbient: pinnedLocal && start.pinned_by_ambient === true ? true : undefined,
    domains: [...(start.domains ?? [])],
    retrievedCount: Math.max(0, start.retrieved_count ?? 0),
    recalled: recalledItems(start.recalled_items),
    omittedTurns: Math.max(0, start.omitted_turns ?? 0),
    tools: (extras.approvals ?? []).map(approvalTool),
    cards: cardTopics(extras.cards),
    effort: start.effort,
    effortReason: start.effort_reason,
    reasoning: reasoning || undefined,
    failover: extras.failover
      ? { from: extras.failover.from_profile, to: extras.failover.to_model }
      : undefined,
    actions: extras.actions?.length ? [...extras.actions] : undefined,
    visionRouted: start.vision_routed === true ? true : undefined,
  };
}

/** The activity of a stored reply, from what the stored message says (route and privacy only). */
export function activityFromMessage(message: Message, cloudModels: readonly string[]): TurnActivity {
  const model = message.model_used ?? null;
  const pinnedLocal = message.pinned_local === true;
  return {
    backend: model ? (!pinnedLocal && cloudModels.includes(model) ? "cloud" : "local") : null,
    model,
    pinnedLocal,
    domains: [...(message.domains ?? [])],
    retrievedCount: 0,
    omittedTurns: 0,
    tools: [],
    cards: cardTopics(message.cards),
    actions: actionsOf(message),
  };
}

/** `[Action run: hue__set_room_light(room="Office")]`, as the daemon ends a reply (Issue #50). */
const ACTION_BREADCRUMB = /^\[Action run: (.+)\]$/;

/**
 * Splits a stored reply into its text and the `[Action run: …]` breadcrumbs the daemon appended
 * (Issue #50): one trailing line per tool call it ran, kept in the model's history so it knows what
 * "them" means next turn. Only trailing lines count, so the bubble shows the answer alone and the
 * activity pill lists the actions.
 */
export function splitActionBreadcrumbs(content: string): { text: string; actions: string[] } {
  const lines = content.split("\n");
  const actions: string[] = [];
  for (let last = lines.at(-1); last !== undefined; last = lines.at(-1)) {
    const action = ACTION_BREADCRUMB.exec(last)?.[1]?.trim();
    if (!action) break;
    actions.unshift(action);
    lines.pop();
  }
  if (actions.length === 0) return { text: content, actions };
  return { text: lines.join("\n").trimEnd(), actions };
}

/** A reply's action breadcrumbs, or `undefined` for none (or for a user message). */
function actionsOf(message: Message): string[] | undefined {
  if (message.role !== "assistant") return undefined;
  const { actions } = splitActionBreadcrumbs(message.content);
  return actions.length > 0 ? actions : undefined;
}

const topicName = (domain: Domain): string => domainLabel[domain] ?? domain;

const plural = (count: number, one: string, many: string) => `${count} ${count === 1 ? one : many}`;

/**
 * Whether the pill says "Stayed local": the turn was pinned by private data of its own (its
 * message, records, cards, files or earlier private turns). Issue #58: not when only the local day
 * summary pinned it, which a local turn carries anyway ("hey, thanks!"). Display only; never a
 * privacy decision (`canRetryOnCloud` reads `pinnedLocal`).
 */
export function stayedLocal(activity: TurnActivity): boolean {
  return activity.pinnedLocal && !activity.pinnedByAmbient;
}

/** Whether a turn did anything worth a pill. A plain answer gets none, so simple turns stay clean. */
export function hasActivity(activity: TurnActivity | undefined): activity is TurnActivity {
  return Boolean(
    activity &&
      (activity.retrievedCount > 0 ||
        activity.tools.length > 0 ||
        (activity.actions?.length ?? 0) > 0 ||
        activity.cards.length > 0 ||
        activity.reasoning ||
        stayedLocal(activity) ||
        activity.visionRouted ||
        activity.omittedTurns > 0 ||
        activity.failover),
  );
}

/** Where the turn ran, in two words. */
export function routeWord(activity: TurnActivity): string | undefined {
  if (stayedLocal(activity)) return "Stayed local";
  if (activity.backend === "cloud") return "Cloud";
  if (activity.backend === "local") return "Local";
  return undefined;
}

/**
 * The collapsed pill's one line, e.g. `Recalled 2 memories · 1 tool · Stayed local`, or
 * `undefined` when the turn did nothing worth showing.
 */
export function activitySummary(activity: TurnActivity | undefined): string | undefined {
  if (!hasActivity(activity)) return undefined;
  const parts: string[] = [];
  if (activity.retrievedCount > 0) {
    parts.push(`Recalled ${plural(activity.retrievedCount, "memory", "memories")}`);
  }
  if (activity.cards.length > 0) {
    const names = activity.cards.slice(0, 2).map(topicName).join(", ");
    parts.push(activity.cards.length > 2 ? `${names} +${activity.cards.length - 2}` : names);
  }
  const actions = activity.actions?.length ?? 0;
  if (actions > 0) parts.push(plural(actions, "action", "actions"));
  if (activity.tools.length > 0) parts.push(plural(activity.tools.length, "tool", "tools"));
  if (activity.reasoning) parts.push("Thought it over");
  if (activity.failover) parts.push("Switched model");
  if (activity.visionRouted && activity.model) parts.push(`Viewed with ${activity.model}`);
  const route = routeWord(activity);
  if (route) parts.push(route);
  return parts.join(" · ");
}

/** One line of the expanded breakdown. */
export interface ActivityRow {
  label: string;
  value: string;
}

/** The expanded breakdown, as plain-text rows (rendered as text, never as HTML). */
export function activityRows(activity: TurnActivity): ActivityRow[] {
  const rows: ActivityRow[] = [];
  const where =
    activity.backend === "cloud" ? "Cloud" : activity.backend === "local" ? "Local" : undefined;
  if (where) {
    rows.push({ label: "Route", value: activity.model ? `${where} (${activity.model})` : where });
  }
  if (stayedLocal(activity)) {
    rows.push({ label: "Privacy", value: "Private data in this turn, so it stayed on this machine" });
  } else if (activity.pinnedLocal) {
    rows.push({ label: "Privacy", value: "Your day summary was in this turn, so it stayed on this machine" });
  } else if (activity.backend === "cloud") {
    rows.push({ label: "Privacy", value: "Cleared for the cloud on this machine" });
  }
  const topics = activity.domains.filter((d) => d !== "public" || activity.domains.length === 1);
  if (topics.length > 0) rows.push({ label: "About", value: topics.map(topicName).join(", ") });
  if (activity.omittedTurns > 0) {
    rows.push({
      label: "Left out",
      value: `${plural(activity.omittedTurns, "earlier private turn", "earlier private turns")} kept on this machine`,
    });
  }
  if (activity.retrievedCount > 0) {
    rows.push({
      label: "Memory",
      value: `Recalled ${plural(activity.retrievedCount, "saved memory or record", "saved memories and records")}`,
    });
  }
  if (activity.cards.length > 0) {
    rows.push({ label: "Cards", value: activity.cards.map(topicName).join(", ") });
  }
  for (const action of activity.actions ?? []) rows.push({ label: "Ran", value: action });
  for (const tool of activity.tools) rows.push({ label: "Tool", value: `${tool.label}: ${tool.status}` });
  if (activity.failover) {
    const { from, to } = activity.failover;
    rows.push({ label: "Switched", value: from ? `From ${from} to ${to}` : `To ${to}` });
  }
  if (activity.effort) {
    rows.push({
      label: "Thinking",
      value: activity.effortReason ? `${activity.effort} (${activity.effortReason})` : activity.effort,
    });
  }
  return rows;
}

/**
 * The user prompt an answer replied to: the closest user message before it, as long as no other
 * answer sits in between. `undefined` when there is none (nothing to retry).
 */
export function promptBefore(messages: readonly Message[], index: number): Message | undefined {
  for (let i = index - 1; i >= 0; i -= 1) {
    const message = messages[i];
    if (!message) return undefined;
    if (message.role === "user") return message.content.trim() ? message : undefined;
    if (message.role === "assistant") return undefined;
  }
  return undefined;
}

/** What `canRetryOnCloud` looks at. */
export interface CloudRetryInput {
  /** The configured cloud model; `null`/`undefined` when there is none. */
  cloudModel: string | null | undefined;
  /** The stored prompt and reply of the turn. */
  prompt: Message | undefined;
  reply: Message;
  /** The activity this view saw for the turn, if it ran here. */
  activity?: TurnActivity;
  policy?: PrivacyPolicy;
}

/**
 * Whether to offer "Retry on cloud" for a turn. Never for a private one: fails closed when there is
 * no cloud model, when the prompt or reply is pinned local (or the daemon is too old to say), when
 * the turn touched a topic the policy keeps local (a missing entry is local only, as on the daemon),
 * or when the policy is not known yet for a turn about anything but public topics.
 *
 * A UI hint only: the daemon's privacy router still decides, and asks before anything consented.
 */
export function canRetryOnCloud({ cloudModel, prompt, reply, activity, policy }: CloudRetryInput): boolean {
  if (!cloudModel || !isRetryablePrompt(prompt)) return false;
  if (activity?.pinnedLocal) return false;
  for (const message of [prompt, reply]) {
    // `pinned_local` is always sent by daemons that have it; its absence means "cannot tell".
    if (message.pinned_local !== false) return false;
  }
  const domains = new Set<Domain>([
    ...(prompt.domains ?? []),
    ...(reply.domains ?? []),
    ...(activity?.domains ?? []),
  ]);
  for (const domain of domains) {
    if (!policy) {
      if (domain !== "public") return false;
      continue;
    }
    if ((policy.domain_policies[domain] ?? "local_only") === "local_only") return false;
  }
  return true;
}

/** What `canAskCloud` looks at, on top of `canRetryOnCloud`. */
export interface AskCloudInput extends CloudRetryInput {
  /** The reply is the last message of the chat. */
  latest: boolean;
  /** The chat is locked to this machine (`Thread.locked_local`); unknown counts as locked. */
  threadLocked: boolean | undefined;
  /** The cloud models the daemon reports, to tell a cloud answer from a local one. */
  cloudModels: readonly string[];
}

/**
 * Issue #54 (ADR-032): whether to show the 1-click "Ask Cloud" chip under a reply. Only on the
 * latest reply, only when it was answered by a local model (a cloud or unknown route never shows
 * it), only in a chat not locked to this machine, and only when "Retry on cloud" itself is allowed
 * (`canRetryOnCloud`: a cloud model, no pinned or local-only data, no files). Fails closed.
 *
 * It sends through the same path as "Retry on cloud": the daemon's privacy router still decides,
 * and asks for consent before anything it keeps behind consent leaves.
 */
export function canAskCloud(input: AskCloudInput): boolean {
  const { latest, threadLocked, cloudModels, cloudModel, reply } = input;
  if (!latest || threadLocked !== false || reply.role !== "assistant") return false;
  const model = reply.model_used;
  if (!model || model === cloudModel || cloudModels.includes(model)) return false;
  const activity = input.activity ?? activityFromMessage(reply, cloudModels);
  if (activity.backend !== "local") return false;
  return canRetryOnCloud(input);
}

/**
 * What the user typed in a stored message, without the daemon's `[Attached: …]` badge lines
 * (Issue #45). For Edit & resend and Copy: a badge names a file that is not stored, so it is not
 * text to send again, and would come back as a fake file chip if it were.
 */
export function editableText(message: Message): string {
  return splitAttachmentBadges(message.content).text;
}

/** Issue #82: the newest message the user sent in this thread, if any. */
export function lastUserMessage(messages: readonly Message[]): Message | undefined {
  for (let index = messages.length - 1; index >= 0; index--) {
    if (messages[index]?.role === "user") return messages[index];
  }
  return undefined;
}

/** The parts of a composer key press that `recallsLastMessage` reads. */
export interface ComposerKey {
  key: string;
  altKey: boolean;
  ctrlKey: boolean;
  metaKey: boolean;
  shiftKey: boolean;
  isComposing: boolean;
}

/**
 * Issue #82: whether ↑ in the composer loads the last sent message for Edit & resend, as in Slack
 * and the terminal. Only a bare ↑ in an empty composer, with no files waiting, nothing streaming
 * and no edit already open: anywhere else ↑ moves the caret as usual, and nothing typed is ever
 * replaced (Edit & resend keeps the earlier draft for Cancel in any case).
 */
export function recallsLastMessage(
  event: ComposerKey,
  state: { draft: string; files: number; busy: boolean; editing: boolean },
): boolean {
  if (event.key !== "ArrowUp" || event.isComposing) return false;
  if (event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return false;
  return state.draft === "" && state.files === 0 && !state.busy && !state.editing;
}

/**
 * Whether a stored prompt can be sent again as it was. Not when it had files (Issue #45): only
 * their badges are stored, so a retry would send the text without what the model was asked to
 * look at.
 */
export function isRetryablePrompt(prompt: Message | undefined): prompt is Message {
  return Boolean(prompt) && splitAttachmentBadges(prompt?.content ?? "").badges.length === 0;
}

/**
 * Whether "Retry locally" may be offered: there is a prompt to resend (one without files) and
 * nothing streaming.
 */
export function canRetryLocally(prompt: Message | undefined, busy: boolean): boolean {
  return isRetryablePrompt(prompt) && !busy;
}

/** How a turn was started from a message action, for the subtle note on its live bubble. */
export type TurnOrigin = "retry_local" | "retry_cloud";

/** The route a message action sends its turn with. The composer's sticky choice is left alone. */
export const retryTarget: Record<TurnOrigin, RouteTarget> = {
  retry_local: "force_local",
  retry_cloud: "force_cloud",
};

export const originNote: Record<TurnOrigin, string> = {
  retry_local: "Retry on this machine",
  retry_cloud: "Retry on the cloud model",
};

/**
 * Whether a message action may start a turn now. Every action that sends goes through this, so
 * none fires while another turn streams or waits for consent.
 */
export function canStartTurn(busy: boolean, text: string | undefined): boolean {
  return !busy && Boolean(text?.trim());
}
