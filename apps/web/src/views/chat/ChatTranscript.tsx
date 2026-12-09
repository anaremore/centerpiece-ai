import type {
  ChatRequest,
  Failover,
  LocalModels,
  Message,
  PrivacyPolicy,
  Thread,
} from "../../api";
import { formatSize } from "../../attachments";
import { FailoverBanner } from "../../components/failover";
import { InlineApprovals } from "../../components/InlineApproval";
import type { ApprovalPrompt } from "../../components/inlineApprovalModel";
import { ProfileUpdatePill, type useProfileInline } from "../../components/profile";
import { ErrorNote } from "../../components/ui";
import type { StreamStore } from "../../streamStore";
import {
  canAskCloud,
  canRetryOnCloud,
  isRetryablePrompt,
  originNote,
  promptBefore,
  type TurnActivity,
} from "../turnActivity";
import { SentFiles } from "./Attachments";
import { canAskCloudDeidentified } from "./askCloudModel";
import { Bubble, HistoryMessage, StreamingReply } from "./MessageList";
import { ConsentCard } from "./PrivacyControls";
import { LocalServerRecovery, StarterPrompts, VisionModelRecovery } from "./RecoveryAndStarters";
import { followKey, Transcript } from "./Transcript";
import type { MemoState, MessageAction, Turn } from "./types";
import { MemoNote } from "./VoiceControls";

/**
 * The conversation transcript: empty-state welcome + starter prompts, stored history messages,
 * live streaming turn / consent card, reconnect banner, profile updates, failover banner,
 * inline approvals, voice memo note, errors and local/vision model recovery actions.
 */
export function ChatTranscript({
  active,
  thread,
  messages,
  turn,
  stream,
  liveActivity,
  activities,
  latestReply,
  busy,
  cloudModel,
  cloudModels,
  policy,
  localModels,
  isRemote,
  error,
  unreachable,
  visionRecovery,
  approvals,
  failover,
  memo,
  profile,
  onOpenSettings,
  onOpenApprovals,
  onPickStarter,
  onMessageAction,
  onAnswerConsent,
  onCancelConsent,
  onCheckNow,
  onDismissFailover,
  onDismissMemo,
  onRetryUnreachable,
  onVisionModelInstalled,
}: {
  active: boolean;
  thread?: Thread;
  messages: Message[];
  turn?: Turn;
  stream: StreamStore;
  liveActivity?: TurnActivity;
  activities: ReadonlyMap<string, TurnActivity>;
  latestReply: number;
  busy: boolean;
  cloudModel: string | null;
  cloudModels: readonly string[];
  policy?: PrivacyPolicy;
  localModels?: LocalModels;
  isRemote: boolean;
  error?: string;
  unreachable?: { request: ChatRequest; canRetry: boolean };
  visionRecovery: boolean;
  approvals: ApprovalPrompt[];
  failover?: Failover;
  memo?: MemoState;
  profile: ReturnType<typeof useProfileInline>;
  onOpenSettings: () => void;
  onOpenApprovals: () => void;
  onPickStarter: (prompt: string) => void;
  onMessageAction: (action: MessageAction) => void;
  onAnswerConsent: (turn: Turn, allow: boolean) => void;
  onCancelConsent: (turn: Turn) => void;
  onCheckNow: () => void;
  onDismissFailover: () => void;
  onDismissMemo: () => void;
  onRetryUnreachable: (request: ChatRequest) => void;
  onVisionModelInstalled: () => void;
}) {
  return (
    <Transcript active={active} follow={followKey(thread?.id, messages, turn)}>
      {messages.length === 0 && !turn && !error && (
        <>
          {/* Issue #93: the empty canvas's faint brass light, behind the welcome. */}
          <div aria-hidden className="lamp-wash pointer-events-none absolute inset-x-0 top-0 h-[560px] max-h-full" />
          <div className="relative m-auto flex w-full max-w-xl flex-col items-center gap-6 text-center text-muted">
            <div>
              <p className="text-lg font-medium tracking-tight text-text">What is on your mind?</p>
              <p className="mt-1">
                {cloudModel
                  ? "Personal topics stay on this machine unless you allow otherwise."
                  : "No cloud model is configured, so everything stays on this machine."}
              </p>
            </div>
            <StarterPrompts onPick={onPickStarter} />
          </div>
        </>
      )}
      {messages.map((message, index) => {
        const prompt =
          message.role === "assistant" ? promptBefore(messages, index) : undefined;
        const activity = activities.get(message.id);
        const cloudRetry = {
          cloudModel,
          prompt,
          reply: message,
          activity,
          policy,
        };
        return (
          <HistoryMessage
            key={message.id}
            message={message}
            isRemote={isRemote}
            onOpenSettings={onOpenSettings}
            activity={activity}
            cloudModels={cloudModels}
            busy={busy}
            canRetry={isRetryablePrompt(prompt)}
            canRetryCloud={canRetryOnCloud(cloudRetry)}
            askCloud={canAskCloud({
              ...cloudRetry,
              latest: index === messages.length - 1,
              threadLocked: thread?.locked_local,
              cloudModels,
            })}
            askCloudDeidentified={canAskCloudDeidentified({
              cloudModel,
              message,
              activity,
              policy,
              cloudModels,
            })}
            onAction={onMessageAction}
            latest={!turn && index === latestReply}
          />
        );
      })}
      {turn && (
        <>
          {!(turn.reconnecting && messages[messages.length - 1]?.role === "user") && (
            <>
              <Bubble mine>
                {turn.request.message}
                {turn.files && (
                  <SentFiles
                    files={turn.files.map((file) => ({ name: file.name, size: formatSize(file.size) }))}
                  />
                )}
              </Bubble>
              {turn.origin && (
                <p className="-mt-5 self-end text-xs text-muted">{originNote[turn.origin]}</p>
              )}
            </>
          )}
          {turn.question ? (
            <ConsentCard
              question={turn.question}
              onAnswer={(allow) => onAnswerConsent(turn, allow)}
              onCancel={() => onCancelConsent(turn)}
            />
          ) : (
            <StreamingReply
              store={stream}
              note={turn.start?.model}
              activity={liveActivity}
              cards={turn.cards}
              isRemote={isRemote}
              onOpenSettings={onOpenSettings}
            />
          )}
          {turn.reconnecting && (
            <p role="status" className="-mt-3 flex flex-wrap items-center gap-x-2 text-sm text-muted">
              Connection lost — waiting to reconnect…
              <button
                type="button"
                onClick={onCheckNow}
                className="min-h-11 rounded-lg px-2 font-medium text-text transition-colors hover:bg-raised md:min-h-8"
              >
                Check now
              </button>
            </p>
          )}
        </>
      )}
      {profile.update && (
        <ProfileUpdatePill
          update={profile.update}
          busy={profile.busy}
          onUndo={() => void profile.undo()}
        />
      )}
      {failover && (
        <FailoverBanner failover={failover} onDismiss={onDismissFailover} />
      )}
      {approvals.length > 0 && (
        <InlineApprovals approvals={approvals} onOpenPulse={onOpenApprovals} />
      )}
      {memo && <MemoNote memo={memo} onClose={onDismissMemo} />}
      <ErrorNote>{error}</ErrorNote>
      {error && unreachable && (
        <LocalServerRecovery
          busy={Boolean(turn)}
          isRemote={isRemote}
          onRetry={
            unreachable.canRetry
              ? () => onRetryUnreachable(unreachable.request)
              : undefined
          }
        />
      )}
      {error && visionRecovery && (
        <VisionModelRecovery
          isRemote={isRemote}
          backend={localModels?.backend}
          recommendedModel={localModels?.recommended_vision_model || "gemma3:4b"}
          onInstalled={onVisionModelInstalled}
        />
      )}
    </Transcript>
  );
}
