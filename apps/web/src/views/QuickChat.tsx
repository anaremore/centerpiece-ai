import { ArrowUp, ExternalLink, Mic, Plus, Square } from "lucide-react";
import { type KeyboardEvent, useEffect, useRef, useState } from "react";
import {
  api,
  ApiError,
  type ApprovalQuestion,
  type ChatRequest,
  type Failover,
  desktop,
  type Domain,
  type Message,
  type RouteTarget,
  streamChat,
  type Thread,
} from "../api";
import { useBrand } from "../brand";
import { FailoverBanner } from "../components/failover";
import { Markdown } from "../components/Markdown";
import { ProfileUpdatePill, ProposalStrip, useProfileInline } from "../components/profile";
import { Button, ErrorNote, Select } from "../components/ui";
import { message as errorMessage, useResource } from "../hooks";
import {
  ApprovalNotice,
  Bubble,
  ConsentCard,
  LocalModelSelect,
  PrivacyPill,
  Reasoning,
  Transcript,
  type Turn,
} from "./Chat";

const PERSONAL: Domain = "notes";

type PttState = "idle" | "recording" | "transcribing";

/** Compact `Alt+Space` spotlight view shared between the native desktop popover and `#/quick-chat`. */
export function QuickChat() {
  const brand = useBrand();
  const pulse = useResource(api.pulse);
  const localModels = useResource(api.localModels);

  const [thread, setThread] = useState<Thread>();
  const [messages, setMessages] = useState<Message[]>([]);
  const [turn, setTurn] = useState<Turn>();
  const [error, setError] = useState<string>();
  const [approvals, setApprovals] = useState<ApprovalQuestion[]>([]);
  /** The last backend switch, until dismissed or the next turn starts. */
  const [failover, setFailover] = useState<Failover>();

  const [draft, setDraft] = useState("");
  const [target, setTarget] = useState<RouteTarget>("auto");
  const [localModel, setLocalModel] = useState("");
  const [ptt, setPtt] = useState<PttState>("idle");
  const profile = useProfileInline();

  const inputRef = useRef<HTMLTextAreaElement>(null);
  const shown = useRef(new AbortController());

  useEffect(() => {
    shown.current = new AbortController();
    return () => shown.current.abort();
  }, []);

  // Autofocus the composer whenever the pre-warmed spotlight window is shown.
  useEffect(() => {
    inputRef.current?.focus();
    const onFocus = () => {
      inputRef.current?.focus();
    };
    const onVisibility = () => {
      if (document.hidden) {
        setPtt((current) => (current === "recording" ? "idle" : current));
      }
    };
    const onKeyDown = (event: globalThis.KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        setPtt((current) => (current === "recording" ? "idle" : current));
        void desktop.hideQuickChat();
      }
    };
    addEventListener("focus", onFocus);
    document.addEventListener("visibilitychange", onVisibility);
    addEventListener("keydown", onKeyDown);
    return () => {
      removeEventListener("focus", onFocus);
      document.removeEventListener("visibilitychange", onVisibility);
      removeEventListener("keydown", onKeyDown);
    };
  }, []);

  function leave(): AbortSignal {
    shown.current.abort();
    shown.current = new AbortController();
    setTurn(undefined);
    setError(undefined);
    setApprovals([]);
    setFailover(undefined);
    return shown.current.signal;
  }

  function startClean() {
    leave();
    setThread(undefined);
    setMessages([]);
    inputRef.current?.focus();
  }

  async function refresh(id: string, signal: AbortSignal): Promise<Message[]> {
    try {
      const loaded = await api.messages(id);
      if (signal.aborted) return [];
      setThread(loaded.thread);
      setMessages(loaded.messages);
      return loaded.messages;
    } catch (cause) {
      if (!signal.aborted) setError(errorMessage(cause));
      return [];
    }
  }

  function takeBack(request: ChatRequest) {
    setTurn(undefined);
    setDraft(request.message);
  }

  async function submit() {
    const text = draft.trim();
    if (!text || turn) return;
    const signal = shown.current.signal;
    const request: ChatRequest = {
      thread_id: thread?.id ?? "",
      message: text,
      domains: [PERSONAL],
      target: thread?.locked_local ? "force_local" : target,
      use_memory: false,
      local_model: localModel || undefined,
      // Quick lookups: the daemon answers fast unless the words ask for more.
      effort: "auto",
      surface: "quick",
    };
    setDraft("");
    profile.setUpdate(undefined);
    setError(undefined);
    setTurn({ request, answer: "" });
    if (!thread) {
      try {
        const created = await api.createThread(text.replace(/\s+/g, " ").slice(0, 60));
        if (signal.aborted) return;
        request.thread_id = created.id;
        setThread(created);
      } catch (cause) {
        if (signal.aborted) return;
        setError(errorMessage(cause));
        takeBack(request);
        return;
      }
    }
    await run(request);
  }

  async function run(request: ChatRequest) {
    const signal = shown.current.signal;
    let failure: string | undefined;
    setError(undefined);
    setApprovals([]);
    setFailover(undefined);
    setTurn({ request, answer: "" });
    try {
      for await (const event of streamChat(request, signal)) {
        if (signal.aborted) return;
        switch (event.type) {
          case "profile_updated":
            profile.setUpdate(event.data);
            break;
          case "start":
            setTurn((current) => current && { ...current, start: event.data });
            break;
          case "failover": {
            const switched = event.data;
            setFailover(switched);
            // The answer comes from the new backend: label it so.
            setTurn(
              (current) =>
                current?.start
                  ? {
                      ...current,
                      start: {
                        ...current.start,
                        model: switched.to_model,
                        backend: switched.to_backend,
                      },
                    }
                  : current,
            );
            break;
          }
          case "delta":
            setTurn(
              (current) => current && { ...current, answer: current.answer + event.data.text },
            );
            break;
          case "reasoning":
            setTurn(
              (current) =>
                current && {
                  ...current,
                  reasoning: ((current.reasoning ?? "") + event.data.text).slice(-4000),
                },
            );
            break;
          case "consent_required":
            setTurn({ request, answer: "", question: event.data });
            return;
          case "approval_required":
            setApprovals((current) => [...current, event.data]);
            break;
          case "error":
            failure = event.data.message;
            break;
          case "done": {
            const model = event.data.model;
            if (model) {
              setTurn((current) =>
                current?.start ? { ...current, start: { ...current.start, model } } : current,
              );
            }
            break;
          }
        }
      }
    } catch (cause) {
      if (signal.aborted) return;
      failure = cause instanceof ApiError ? cause.message : "The connection to the daemon was lost.";
    }
    const stored = await refresh(request.thread_id, signal);
    if (signal.aborted) return;
    setTurn(undefined);
    void profile.refresh();
    if (failure) {
      setError(failure);
      const last = stored.findLast((message) => message.role === "user");
      if (last?.content !== request.message) takeBack(request);
    }
  }

  async function stop(id: string) {
    const signal = leave();
    await new Promise((resolve) => setTimeout(resolve, 300));
    await refresh(id, signal);
  }

  function answerConsent({ request, question }: Turn, allow: boolean) {
    void run(
      allow
        ? { ...request, consent_token: question?.consent_token }
        : { ...request, consent_token: undefined, target: "force_local" },
    );
  }

  async function startPtt() {
    if (ptt !== "idle" || !desktop.isDesktop) return;
    setError(undefined);
    setPtt("recording");
    try {
      await desktop.pttStart();
    } catch (cause) {
      setPtt("idle");
      setError(errorMessage(cause));
    }
  }

  async function stopPtt() {
    if (ptt !== "recording") return;
    setPtt("transcribing");
    try {
      const result = await desktop.pttStop();
      const spoken = result.text.trim();
      if (spoken) {
        setDraft((current) => (current.trim() ? `${current.trimEnd()} ${spoken}` : spoken));
      }
    } catch (cause) {
      const msg =
        cause instanceof ApiError && cause.code === "audio_unavailable"
          ? "Push-to-Talk needs a local speech-to-text server. Add [daemon.audio] to config.toml."
          : errorMessage(cause);
      setError(msg);
    } finally {
      setPtt("idle");
      inputRef.current?.focus();
    }
  }

  function openControlPlane() {
    if (desktop.isDesktop) {
      void desktop.openControlPlane().catch((cause) => setError(errorMessage(cause)));
    } else {
      location.assign("/pulse");
    }
  }

  function onComposerKeyDown(event: KeyboardEvent<HTMLTextAreaElement>) {
    if (event.key === "Enter" && !event.shiftKey && !event.nativeEvent.isComposing) {
      event.preventDefault();
      void submit();
    }
  }

  const cloudModel = pulse.data?.cloud_model ?? null;
  const cloudModels = pulse.data?.cloud_models ?? [];
  const lastModel = messages.findLast((message) => message.role === "assistant")?.model_used;

  return (
    <div className="flex h-dvh flex-col overflow-hidden bg-bg text-text">
      <header
        data-tauri-drag-region
        className="flex min-h-11 shrink-0 items-center justify-between gap-2 border-b border-line bg-panel px-3 py-1.5 select-none"
      >
        <div data-tauri-drag-region className="flex min-w-0 items-center gap-2">
          <img src="/icon.svg" alt="" className="size-5 shrink-0" />
          <span className="truncate text-sm font-semibold">{brand.display_name}</span>
          <PrivacyPill
            locked={turn?.start?.locked_local || thread?.locked_local || false}
            start={turn?.start}
            lastModel={lastModel}
            cloudModel={cloudModel}
            cloudModels={cloudModels}
            target={target}
          />
        </div>
        <div className="flex shrink-0 items-center gap-1">
          <Button
            look="ghost"
            className="min-h-8 px-2 text-xs"
            aria-label="New quick chat"
            title="New quick chat"
            onClick={startClean}
          >
            <Plus aria-hidden className="size-3.5" />
            New
          </Button>
          <Button
            look="ghost"
            className="min-h-8 px-2 text-xs"
            onClick={openControlPlane}
            title="Open the full control plane in your default browser"
          >
            <ExternalLink aria-hidden className="size-3.5" />
            Open Control Plane
          </Button>
        </div>
      </header>

      <Transcript active length={messages.length + (turn ? 1 + turn.answer.length : 0)}>
        {messages.length === 0 && !turn && !error && (
          <div className="m-auto max-w-sm text-center text-muted">
            <p className="text-sm font-medium text-text">Quick Chat</p>
            <p className="mt-1 text-xs">
              {desktop.isDesktop
                ? "Type a question or hold the mic to speak. Press Esc to hide."
                : "Type a question. Everything stays local unless you allow otherwise."}
            </p>
          </div>
        )}
        {messages.map((message) => (
          <Bubble key={message.id} mine={message.role === "user"} note={message.model_used}>
            {message.role === "user" ? message.content : <Markdown text={message.content} />}
          </Bubble>
        ))}
        {turn && (
          <>
            <Bubble mine>{turn.request.message}</Bubble>
            {turn.question ? (
              <ConsentCard
                question={turn.question}
                onAnswer={(allow) => answerConsent(turn, allow)}
                onCancel={() => takeBack(turn.request)}
              />
            ) : (
              <Bubble note={turn.start?.model}>
                {turn.reasoning && <Reasoning text={turn.reasoning} thinking={!turn.answer} />}
                {turn.answer ? (
                  <Markdown text={turn.answer} />
                ) : (
                  !turn.reasoning && (
                    <span className="text-muted motion-safe:animate-pulse">Thinking…</span>
                  )
                )}
              </Bubble>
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
          <FailoverBanner failover={failover} onDismiss={() => setFailover(undefined)} />
        )}
        {approvals.length > 0 && (
          <ApprovalNotice approvals={approvals} onOpen={openControlPlane} />
        )}
        <ErrorNote>{error}</ErrorNote>
      </Transcript>

      {profile.proposal && (
        <ProposalStrip
          proposal={profile.proposal}
          busy={profile.busy}
          onDecide={(decision) =>
            profile.proposal && void profile.decide(profile.proposal.id, decision)
          }
        />
      )}

      <form
        className="shrink-0 border-t border-line bg-panel px-3 py-2"
        onSubmit={(event) => {
          event.preventDefault();
          void submit();
        }}
      >
        <div className="rounded-xl border border-line bg-bg p-1.5 focus-within:border-muted">
          <textarea
            ref={inputRef}
            aria-label="Quick message"
            placeholder={
              ptt === "recording"
                ? "Listening… release mic to transcribe"
                : ptt === "transcribing"
                  ? "Transcribing locally…"
                  : "Ask anything…"
            }
            rows={2}
            className="field-sizing-content max-h-28 w-full resize-none bg-transparent px-2 py-1 text-sm outline-none placeholder:text-muted"
            value={draft}
            onChange={(event) => setDraft(event.target.value)}
            onKeyDown={onComposerKeyDown}
          />
          <div className="flex flex-wrap items-center gap-1.5 pt-1">
            <Select
              aria-label="Model"
              className="min-h-8 text-xs"
              value={thread?.locked_local ? "force_local" : target}
              disabled={thread?.locked_local}
              onChange={(event) => setTarget(event.target.value as RouteTarget)}
            >
              <option value="auto">Auto</option>
              <option value="force_local">Local</option>
              <option value="force_cloud" disabled={!cloudModel}>
                Cloud
              </option>
            </Select>
            <LocalModelSelect
              models={localModels.data}
              value={localModel}
              onChange={setLocalModel}
              hidden={target === "force_cloud" && !thread?.locked_local}
            />
            <Button
              look={ptt === "recording" ? "danger" : "ghost"}
              className={`min-h-8 px-2 text-xs ${ptt === "recording" ? "motion-safe:animate-pulse" : ""}`}
              aria-label={
                ptt === "recording"
                  ? "Release to transcribe"
                  : ptt === "transcribing"
                    ? "Transcribing"
                    : "Hold to speak (Push-to-Talk)"
              }
              title={
                desktop.isDesktop
                  ? "Hold to speak (local Push-to-Talk, never saved to memory)"
                  : "Push-to-Talk requires the native desktop companion"
              }
              disabled={!desktop.isDesktop || ptt === "transcribing"}
              onPointerDown={(event) => {
                event.currentTarget.setPointerCapture(event.pointerId);
                void startPtt();
              }}
              onPointerUp={() => void stopPtt()}
              onPointerCancel={() => void stopPtt()}
            >
              <Mic aria-hidden className="size-3.5" />
              {ptt === "recording" ? "Listening…" : ptt === "transcribing" ? "Transcribing…" : "Hold"}
            </Button>
            {turn && thread && !turn.question ? (
              <Button
                key="stop"
                aria-label="Stop"
                className="ml-auto min-h-8 px-2.5"
                onClick={() => void stop(thread.id)}
              >
                <Square aria-hidden className="size-3.5" />
              </Button>
            ) : (
              <Button
                key="send"
                type="submit"
                look="primary"
                aria-label="Send"
                className="ml-auto min-h-8 px-2.5"
                disabled={Boolean(turn) || !draft.trim()}
              >
                <ArrowUp aria-hidden className="size-3.5" />
              </Button>
            )}
          </div>
        </div>
      </form>
    </div>
  );
}
