import type {
  ChatRequest,
  ConsentQuestion,
  HydratedCard,
  Message,
  TurnStart,
  VoiceMemoResult,
} from "../../api";
import type { PendingAttachment } from "../../attachments";
import type { TurnOrigin } from "../turnActivity";

/**
 * A message that has been sent and is not part of the stored conversation yet. Only its rare
 * lifecycle events live here; the streaming answer and reasoning go to a `StreamStore`, so that
 * tokens re-render the live reply alone (see `StreamingReply`).
 */
export interface Turn {
  request: ChatRequest;
  start?: TurnStart;
  question?: ConsentQuestion;
  /** Structured domain cards (`event: cards`), shown above the answer. */
  cards?: HydratedCard[];
  /** Set when a message action (Retry) started the turn, for a subtle note on its live bubble. */
  origin?: TurnOrigin;
  /** Files sent with the message (Issue #45), put back in the composer if it is not stored. */
  files?: readonly PendingAttachment[];
  /** Issue #67: the stream was lost; the bubble stays until the stored history settles it. */
  reconnecting?: boolean;
}

/** What a message's action row asks the view to do (Issue #46, Issue #91). */
export type MessageAction =
  | { kind: "edit"; message: Message }
  | { kind: "retry"; message: Message; origin: TurnOrigin }
  | { kind: "ask_cloud_deidentified"; message: Message };

/** The last voice memo sent from this view. */
export type MemoState =
  | { kind: "uploading"; name: string }
  | { kind: "done"; name: string; result: VoiceMemoResult }
  | { kind: "failed"; name: string; message: string };

export const NO_MODELS: readonly string[] = [];
