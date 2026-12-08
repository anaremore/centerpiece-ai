import { type Dispatch, type MutableRefObject, type SetStateAction, useEffect, useRef } from "react";
import {
  ApiError,
  type ChatRequest,
  type Failover,
  type HydratedCard,
  type Message,
  streamChat,
  type TurnStart,
} from "../../api";
import { ATTACHMENT_ONLY_PROMPT, type PendingAttachment } from "../../attachments";
import { cardsFromEvent } from "../../components/cardModel";
import type { ApprovalPrompt } from "../../components/inlineApprovalModel";
import type { useProfileInline } from "../../components/profile";
import type { StreamStore } from "../../streamStore";
import {
  isConnectionLoss,
  RECONCILE_EVERY_MS,
  RECONCILE_FOR_MS,
  type Reconcile,
  reconcile,
} from "../reconnect";
import {
  activityFromTurn,
  splitActionBreadcrumbs,
  type TurnActivity,
  type TurnOrigin,
} from "../turnActivity";
import type { Turn } from "./types";

/** Issue #67: a turn whose stream ended badly, until the stored history settles it. */
export interface Unsettled {
  request: ChatRequest;
  origin?: TurnOrigin;
  files?: readonly PendingAttachment[];
  /** The text the stored user message has if it was kept. */
  sent: string;
  failure?: string;
  failureCode?: string;
  /** Cut off, rather than ended by the hub. */
  lost: boolean;
  since: number;
  signal: AbortSignal;
}

const LOST_TEXT = "The connection to the daemon was lost.";

/**
 * Runs a chat turn over SSE (`streamChat`), updates live streaming state, reconciles cut-off
 * streams against stored history, and polls while reconnecting (Issue #67).
 */
export function useTurnStream({
  shown,
  unsettled,
  stream,
  turn,
  setTurn,
  setError,
  setUnreachable,
  setVisionRecovery,
  setApprovals,
  setFailover,
  setActivities,
  profile,
  reloadThreads,
  refresh,
  takeBack,
}: {
  shown: MutableRefObject<AbortController>;
  unsettled: MutableRefObject<Unsettled | undefined>;
  stream: StreamStore;
  turn?: Turn;
  setTurn: Dispatch<SetStateAction<Turn | undefined>>;
  setError: Dispatch<SetStateAction<string | undefined>>;
  setUnreachable: Dispatch<
    SetStateAction<{ request: ChatRequest; canRetry: boolean } | undefined>
  >;
  setVisionRecovery: Dispatch<SetStateAction<boolean>>;
  setApprovals: Dispatch<SetStateAction<ApprovalPrompt[]>>;
  setFailover: Dispatch<SetStateAction<Failover | undefined>>;
  setActivities: Dispatch<SetStateAction<ReadonlyMap<string, TurnActivity>>>;
  profile: ReturnType<typeof useProfileInline>;
  reloadThreads: () => void;
  refresh: (id: string, signal: AbortSignal, quiet?: boolean) => Promise<Message[] | null>;
  takeBack: (
    request: ChatRequest,
    origin?: TurnOrigin,
    sent?: readonly PendingAttachment[],
  ) => void;
}) {
  const checking = useRef(false);

  async function run(
    request: ChatRequest,
    origin?: TurnOrigin,
    sentFiles?: readonly PendingAttachment[],
  ) {
    const signal = shown.current.signal;
    let failure: string | undefined;
    let failureCode: string | undefined;
    let lost = false;
    // What the turn did, for its activity pill once the reply is stored.
    let started: TurnStart | undefined;
    let switched: Failover | undefined;
    let replyId: string | undefined;
    let shownCards: HydratedCard[] | undefined;
    const asked: ApprovalPrompt[] = [];
    setError(undefined);
    setUnreachable(undefined);
    setVisionRecovery(false);
    setApprovals([]);
    setFailover(undefined);
    stream.reset();
    setTurn({ request, origin, files: sentFiles });
    try {
      for await (const event of streamChat(request, signal)) {
        if (signal.aborted) return;
        switch (event.type) {
          case "profile_updated":
            profile.setUpdate(event.data);
            break;
          case "start":
            started = event.data;
            setTurn((current) => current && { ...current, start: event.data });
            break;
          case "cards": {
            const next = cardsFromEvent(event.data);
            shownCards = next;
            setTurn((current) => current && { ...current, cards: next });
            break;
          }
          case "failover": {
            switched = event.data;
            const to = switched;
            if (started) started = { ...started, model: to.to_model, backend: to.to_backend };
            setFailover(to);
            // The answer comes from the new backend: label it so.
            setTurn(
              (current) =>
                current?.start
                  ? {
                      ...current,
                      start: {
                        ...current.start,
                        model: to.to_model,
                        backend: to.to_backend,
                      },
                    }
                  : current,
            );
            break;
          }
          case "delta":
            stream.appendAnswer(event.data.text);
            break;
          case "status":
            // Shown until the next chunk, which clears it: a cold local model loading, or a tool
            // running between the model's rounds (Issue #70).
            stream.setStatus(event.data);
            break;
          case "reasoning":
            // Only the tail is ever shown, so the store keeps only that.
            stream.appendReasoning(event.data.text);
            break;
          case "consent_required":
            stream.reset();
            setTurn({ request, origin, files: sentFiles, question: event.data });
            reloadThreads();
            return;
          case "approval_required":
            asked.push(event.data);
            setApprovals((current) => [...current, event.data]);
            break;
          case "error":
            failure = event.data.message;
            failureCode = event.data.code;
            break;
          case "done": {
            // The whole answer on screen now, not a frame later, and no tool still "running".
            stream.setStatus(null);
            stream.flush();
            // Failover may have moved the turn to another model after `start`.
            const model = event.data.model;
            replyId = event.data.message_id;
            if (model && started) started = { ...started, model };
            if (model) {
              setTurn(
                (current) =>
                  current?.start ? { ...current, start: { ...current.start, model } } : current,
              );
            }
            break;
          }
        }
      }
    } catch (cause) {
      if (signal.aborted) return;
      lost = isConnectionLoss(cause);
      failure = cause instanceof ApiError ? cause.message : LOST_TEXT;
    } finally {
      // The encoded files are not needed once sent; the daemon keeps only a badge per file.
      request.attachments = undefined;
    }
    // Issue #67: a stream that ended with neither an answer nor an error was cut off too.
    if (!replyId && !failure) {
      lost = true;
      failure = LOST_TEXT;
    }
    // What arrived stays visible while the stored conversation loads.
    stream.flush();
    const reasoning = stream.getSnapshot().reasoning;
    const stored = await refresh(request.thread_id, signal, Boolean(failure));
    if (signal.aborted) return;
    const reply = replyId
      ? stored?.find((message) => message.id === replyId && message.role === "assistant")
      : undefined;
    if (started && reply) {
      const activity = activityFromTurn(started, {
        approvals: asked,
        reasoning,
        failover: switched,
        cards: shownCards,
        actions: splitActionBreadcrumbs(reply.content).actions,
      });
      setActivities((current) => new Map(current).set(reply.id, activity));
    }
    const unsettledTurn: Unsettled = {
      request,
      origin,
      files: sentFiles,
      sent: request.message || (sentFiles ? ATTACHMENT_ONLY_PROMPT : ""),
      failure,
      failureCode,
      lost,
      since: Date.now(),
      signal,
    };
    const outcome = failure ? reconcile(stored, unsettledTurn.sent, lost, false) : "answered";
    if (outcome === "wait") {
      // Issue #67: never put the message back unverified; sending it again would duplicate it.
      unsettled.current = unsettledTurn;
      setTurn((current) => current && { ...current, reconnecting: true });
      return;
    }
    settle(unsettledTurn, outcome);
  }

  /** Ends a turn once the stored history has settled what became of it. */
  function settle(ended: Unsettled, outcome: Exclude<Reconcile, "wait">) {
    unsettled.current = undefined;
    setTurn(undefined);
    reloadThreads();
    void profile.refresh();
    // An answer the hub finished while the stream was gone needs no error.
    if (ended.failure && !(ended.lost && outcome === "answered")) {
      setError(ended.failure);
      // Issue #66: the local model server is not running. A text prompt can be sent again as it
      // was once the server is back; files are not kept, so a turn with files goes back by hand.
      if (ended.failureCode === "local_server_unreachable") {
        setUnreachable({
          request: { ...ended.request, attachments: undefined },
          canRetry: !ended.files?.length,
        });
      }
      if (ended.failureCode === "vision_unsupported") {
        setVisionRecovery(true);
      }
    }
    // Some refusals come before anything is stored. Then the text goes back for another try.
    if (outcome === "take_back") takeBack(ended.request, ended.origin, ended.files);
  }

  /** Issue #67: reloads the history of a turn whose stream was lost, and settles it if it can. */
  async function checkNow() {
    const waiting = unsettled.current;
    if (!waiting || checking.current) return;
    checking.current = true;
    const stored = await refresh(waiting.request.thread_id, waiting.signal, true);
    checking.current = false;
    if (waiting !== unsettled.current || waiting.signal.aborted) return;
    const expired = Date.now() - waiting.since > RECONCILE_FOR_MS;
    const outcome = reconcile(stored, waiting.sent, waiting.lost, expired);
    if (outcome !== "wait") settle(waiting, outcome);
  }

  const checkNowRef = useRef(checkNow);
  checkNowRef.current = checkNow;
  const reconnecting = Boolean(turn?.reconnecting);

  // Checks when the phone is back (online, shown again, Capacitor's `resume`), and every few
  // seconds for a while, as the hub may still be finishing the answer.
  useEffect(() => {
    if (!reconnecting) return;
    const check = () => void checkNowRef.current();
    const onVisible = () => {
      if (document.visibilityState === "visible") check();
    };
    const until = Date.now() + RECONCILE_FOR_MS + RECONCILE_EVERY_MS;
    const timer = setInterval(() => {
      if (Date.now() > until) clearInterval(timer);
      else onVisible();
    }, RECONCILE_EVERY_MS);
    window.addEventListener("online", check);
    document.addEventListener("visibilitychange", onVisible);
    document.addEventListener("resume", check);
    return () => {
      clearInterval(timer);
      window.removeEventListener("online", check);
      document.removeEventListener("visibilitychange", onVisible);
      document.removeEventListener("resume", check);
    };
  }, [reconnecting]);

  return { run, checkNow, reconnecting };
}
