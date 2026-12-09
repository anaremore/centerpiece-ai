import { ChevronDown, Pencil, Plus } from "lucide-react";
import { type KeyboardEvent, type ReactNode, type RefObject, useEffect, useRef, useState } from "react";
import {
  type Domain,
  DOMAINS,
  type DomainPolicy,
  type EffortSupport,
  type LocalModels,
  type PrivacyPolicy,
  type ReasoningEffort,
  type RouteTarget,
  type TurnStart,
} from "../../api";
import { pastedFiles, type PendingAttachment } from "../../attachments";
import { previewTopic } from "../../classify";
import { BottomSheet } from "../../components/BottomSheet";
import { Button, Select, type Tone, toneText } from "../../components/ui";
import { domainLabel } from "../../labels";
import { recallsLastMessage } from "../turnActivity";
import { AttachButton, AttachmentChips } from "./Attachments";
import { EffortSelect, LocalModelSelect, SendButton } from "./PrivacyControls";
import type { MemoState } from "./types";
import { LiveMicButton, MemoButton } from "./VoiceControls";

const routeTone: Record<DomainPolicy, Tone> = {
  local_only: "local",
  ask_before_cloud: "ask",
  cloud_allowed: "cloud",
};
const routeLabel: Record<DomainPolicy, string> = {
  local_only: "Local",
  ask_before_cloud: "Ask",
  cloud_allowed: "Cloud",
};
const strictness: DomainPolicy[] = ["cloud_allowed", "ask_before_cloud", "local_only"];

/**
 * A quiet chip with what the message seems to be about and where it would go, e.g.
 * `Public · Cloud`. Opens a small menu to choose the topic for this message only, or to turn off
 * the search of saved memories and records. Once a turn starts it shows the daemon's decision.
 */
export function TopicPill({
  draft,
  start,
  override,
  onOverride,
  useMemory,
  onUseMemory,
  policy,
  local,
  attached = [],
}: {
  draft: string;
  start?: TurnStart;
  override?: Domain;
  onOverride: (domain?: Domain) => void;
  useMemory: boolean;
  onUseMemory: (on: boolean) => void;
  policy?: PrivacyPolicy;
  /** The turn cannot go to the cloud whatever it is about. */
  local: boolean;
  /** The domains of the files attached to the next message (`vision`, `notes`). */
  attached?: Domain[];
}) {
  const [open, setOpen] = useState(false);
  const box = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const onPointer = (event: PointerEvent) => {
      if (!box.current?.contains(event.target as Node)) setOpen(false);
    };
    const onKey = (event: globalThis.KeyboardEvent) => {
      if (event.key === "Escape") setOpen(false);
    };
    document.addEventListener("pointerdown", onPointer);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("pointerdown", onPointer);
      document.removeEventListener("keydown", onKey);
    };
  }, [open]);

  const guess = previewTopic(draft);
  if (!start && !override && !draft.trim() && !open && attached.length === 0) return null;

  const typed = override ? [override] : draft.trim() ? guess.domains : [];
  const domains = start?.domains ?? [...new Set([...typed, ...attached])];
  let route: DomainPolicy;
  if (start) {
    route = start.backend === "cloud" ? "cloud_allowed" : "local_only";
  } else if (local) {
    route = "local_only";
  } else {
    // A missing entry is local only, as on the daemon.
    const policies = domains.map((d) => policy?.domain_policies[d] ?? "local_only");
    route = strictness[Math.max(...policies.map((p) => strictness.indexOf(p)))] ?? "local_only";
  }
  const personal = !start && !override && attached.length === 0 && guess.personal;
  const shown = domains.filter((d) => d !== "public" || domains.length === 1);
  const topic = personal
    ? "Personal"
    : shown.slice(0, 2).map((d) => domainLabel[d]).join(" + ") +
      (shown.length > 2 ? ` +${shown.length - 2}` : "");
  const records = start?.retrieved_count
    ? ` (${start.retrieved_count} record${start.retrieved_count === 1 ? "" : "s"})`
    : "";

  return (
    <div ref={box} className="relative">
      <button
        type="button"
        aria-haspopup="true"
        aria-expanded={open}
        title={
          start
            ? "Where this message went, as decided on this machine"
            : "A guess while you type. This machine decides when you send, also from saved records."
        }
        onClick={() => setOpen((value) => !value)}
        className={`inline-flex min-h-8 items-center gap-1 rounded-lg px-2 text-xs font-medium whitespace-nowrap transition-colors hover:bg-raised aria-expanded:bg-raised ${toneText[routeTone[route]]}`}
      >
        {topic}
        <span className="text-muted">·</span>
        {routeLabel[route]}
        {records && <span className="font-normal text-muted">{records}</span>}
        {override && <span className="sr-only">(chosen by you)</span>}
        <ChevronDown aria-hidden className="size-3.5" />
      </button>
      {open && (
        <div
          role="group"
          aria-label="Topic of this message"
          className="absolute bottom-full left-0 z-10 mb-2 flex w-60 flex-col gap-0.5 rounded-xl border border-line-strong bg-panel p-1.5 text-sm shadow-xl"
        >
          {[undefined, ...DOMAINS].map((choice) => (
            <label
              key={choice ?? "auto"}
              className="flex min-h-8 cursor-pointer items-center gap-2 rounded-md px-2 hover:bg-raised"
            >
              <input
                type="radio"
                name="topic"
                className="accent-local"
                checked={override === choice}
                onChange={() => {
                  onOverride(choice);
                  setOpen(false);
                }}
              />
              {choice ? domainLabel[choice] : "Auto (decided on this machine)"}
            </label>
          ))}
          <label className="mt-1 flex min-h-8 cursor-pointer items-center gap-2 border-t border-line px-2 pt-2 text-muted">
            <input
              type="checkbox"
              className="size-4 accent-local"
              checked={useMemory}
              onChange={(event) => onUseMemory(event.target.checked)}
            />
            Search saved memories &amp; records
          </label>
        </div>
      )}
    </div>
  );
}

export function Composer({
  draft,
  onDraft,
  inputRef,
  editing,
  onCancelEdit,
  onRecallLast,
  onSubmit,
  onStop,
  waiting,
  files,
  onRemoveFile,
  onFiles,
  canSend,
  notice,
  trailing,
  options,
  children,
}: {
  draft: string;
  onDraft: (draft: string) => void;
  inputRef: RefObject<HTMLTextAreaElement | null>;
  /** An earlier message is loaded for "Edit & resend". */
  editing: boolean;
  onCancelEdit: () => void;
  /** Issue #82: ↑ in an empty composer; loads the last sent message, `false` if there is none. */
  onRecallLast?: () => boolean;
  onSubmit: () => void;
  onStop?: () => void;
  waiting: boolean;
  files: readonly PendingAttachment[];
  onRemoveFile: (id: string) => void;
  /** Files pasted or picked here (images and text attach; `.wav` memos are transcribed). */
  onFiles: (files: File[]) => void;
  canSend: boolean;
  notice?: string;
  /** The live mic, once for the phone's row (`mobile`) and once for the wide bar. */
  trailing?: (mobile: boolean) => ReactNode;
  /**
   * Issue #94: the phone's `+` options, in a bottom sheet of 44px rows (clear of the keyboard,
   * never a clipped popover). `close` dismisses the sheet.
   */
  options: (close: () => void) => ReactNode;
  /** The wide composer bar's inline controls. */
  children: ReactNode;
}) {
  const [optionsOpen, setOptionsOpen] = useState(false);
  const closeOptions = () => setOptionsOpen(false);

  function onKeyDown(event: KeyboardEvent) {
    if (event.key === "Enter" && !event.shiftKey && !event.nativeEvent.isComposing) {
      event.preventDefault();
      onSubmit();
    } else if (event.key === "Escape" && editing) {
      event.preventDefault();
      onCancelEdit();
    } else if (
      onRecallLast &&
      recallsLastMessage(
        {
          key: event.key,
          altKey: event.altKey,
          ctrlKey: event.ctrlKey,
          metaKey: event.metaKey,
          shiftKey: event.shiftKey,
          isComposing: event.nativeEvent.isComposing,
        },
        { draft, files: files.length, busy: waiting, editing },
      ) &&
      onRecallLast()
    ) {
      event.preventDefault();
    }
  }
  return (
    <>
      <form
        // Issue #64: on a phone the conversation hides the tab bar, so the composer is the bottom
        // edge and clears the gesture bar itself.
        className="mx-auto w-full max-w-3xl px-2.5 pt-1 pb-[calc(0.5rem+var(--safe-bottom))] md:px-4 md:pb-4"
        onSubmit={(event) => {
          event.preventDefault();
          onSubmit();
        }}
      >
        {editing && (
          <div
            role="status"
            className="mb-1.5 flex items-center gap-2 rounded-xl border border-line bg-panel py-1 pr-1 pl-3 text-xs text-muted"
          >
            <Pencil aria-hidden className="size-3.5 shrink-0" />
            <span className="min-w-0 grow">
              Editing an earlier message. It sends as a new message; the original stays.
            </span>
            <button
              type="button"
              onClick={onCancelEdit}
              className="inline-flex min-h-7 shrink-0 items-center rounded-md px-2 font-medium text-text transition-colors hover:bg-raised"
            >
              Cancel
            </button>
          </div>
        )}
        {notice && (
          <p role="status" className="mb-1.5 px-2 text-xs text-ask">
            {notice}
          </p>
        )}
        <div className="rounded-[24px] border border-line bg-panel shadow-lg transition-colors focus-within:border-accent/45 md:rounded-2xl">
          <AttachmentChips files={files} onRemove={onRemoveFile} className="px-2.5 pt-2 md:px-3" />
          <div className="flex items-end gap-1 px-1.5 py-1 md:block md:p-0">
            <button
              type="button"
              onClick={() => setOptionsOpen((open) => !open)}
              aria-label="Chat options"
              aria-haspopup="dialog"
              aria-expanded={optionsOpen}
              className={`inline-flex size-8 shrink-0 items-center justify-center rounded-full text-muted transition-colors hover:bg-raised hover:text-text md:hidden ${optionsOpen ? "bg-raised text-text" : ""}`}
            >
              <Plus
                aria-hidden
                className={`size-4 transition-transform duration-150 ${optionsOpen ? "rotate-45" : ""}`}
              />
            </button>
            <textarea
              ref={inputRef}
              aria-label="Message"
              placeholder="Ask anything…"
              rows={1}
              className="field-sizing-content max-h-36 min-h-8 w-full flex-1 resize-none bg-transparent px-1.5 py-1 text-[0.9375rem] leading-[1.5] outline-none placeholder:text-muted md:max-h-48 md:min-h-[3.25rem] md:px-4 md:pt-3 md:pb-1 md:leading-[1.6]"
              value={draft}
              onChange={(event) => onDraft(event.target.value)}
              onKeyDown={onKeyDown}
              onPaste={(event) => {
                // Only a paste of files (a screenshot, a copied image or file) attaches; text pastes.
                const pasted = pastedFiles(event.clipboardData);
                if (pasted.length === 0) return;
                event.preventDefault();
                onFiles(pasted);
              }}
            />
            <div className="flex shrink-0 items-center gap-0.5 md:hidden">
              <AttachButton onFiles={onFiles} />
              {trailing?.(true)}
              <SendButton onStop={onStop} disabled={waiting || !canSend} />
            </div>
          </div>
          <div className="hidden flex-wrap items-center gap-0.5 px-2 pb-2 md:flex">
            {children}
            <AttachButton onFiles={onFiles} />
            {trailing?.(false)}
            <SendButton onStop={onStop} disabled={waiting || !canSend} />
          </div>
        </div>
      </form>
      <BottomSheet
        open={optionsOpen}
        onClose={closeOptions}
        title="Chat options"
        actions={
          <Button look="primary" onClick={closeOptions}>
            Done
          </Button>
        }
      >
        <div className="flex flex-col divide-y divide-line">{options(closeOptions)}</div>
      </BottomSheet>
    </>
  );
}

/** Issue #94: one 44px row of the phone's chat options sheet: a label and its control. */
export function OptionRow({ label, children }: { label: string; children: ReactNode }) {
  return (
    <label className="flex min-h-11 items-center justify-between gap-3 py-1">
      <span className="shrink-0 text-sm text-muted">{label}</span>
      {children}
    </label>
  );
}

/**
 * Full-view Chat composer bar wired with desktop inline controls, mobile `+` options bottom sheet,
 * live tap-to-speak microphone, and WAV memo upload.
 */
export function ChatComposer({
  active,
  onList,
  draft,
  onDraft,
  inputRef,
  micStart,
  editing,
  onCancelEdit,
  onRecallLast,
  onSubmit,
  onStop,
  waiting,
  files,
  onRemoveFile,
  onFiles,
  canSend,
  notice,
  onTranscript,
  onMicError,
  override,
  onOverride,
  useMemory,
  onUseMemory,
  composerTarget,
  pickerDisabled,
  target,
  onTarget,
  cloudModel,
  localModels,
  localModel,
  onLocalModel,
  effortSupport,
  effort,
  onEffort,
  memo,
  onSendMemo,
  turnStart,
  policy,
  attachedDomains,
  spaceLocalOnly = false,
}: {
  active: boolean;
  onList: boolean;
  draft: string;
  onDraft: (draft: string) => void;
  inputRef: RefObject<HTMLTextAreaElement | null>;
  micStart: RefObject<(() => void) | null>;
  editing: boolean;
  onCancelEdit: () => void;
  onRecallLast: () => boolean;
  onSubmit: () => void;
  onStop?: () => void;
  waiting: boolean;
  files: readonly PendingAttachment[];
  onRemoveFile: (id: string) => void;
  onFiles: (files: File[]) => void;
  canSend: boolean;
  notice?: string;
  onTranscript: (text: string) => void;
  onMicError: (message: string) => void;
  override?: Domain;
  onOverride: (domain?: Domain) => void;
  useMemory: boolean;
  onUseMemory: (on: boolean) => void;
  composerTarget: RouteTarget;
  pickerDisabled: boolean;
  target: RouteTarget;
  onTarget: (target: RouteTarget) => void;
  cloudModel: string | null;
  localModels?: LocalModels;
  localModel: string;
  onLocalModel: (model: string) => void;
  effortSupport?: EffortSupport;
  effort: ReasoningEffort;
  onEffort: (effort: ReasoningEffort) => void;
  memo?: MemoState;
  onSendMemo: (file: File) => void;
  turnStart?: TurnStart;
  policy?: PrivacyPolicy;
  attachedDomains: Domain[];
  spaceLocalOnly?: boolean;
}) {
  return (
    <Composer
      draft={draft}
      onDraft={onDraft}
      inputRef={inputRef}
      editing={editing}
      onCancelEdit={onCancelEdit}
      onRecallLast={onRecallLast}
      onSubmit={onSubmit}
      onStop={onStop}
      waiting={waiting}
      files={files}
      onRemoveFile={onRemoveFile}
      onFiles={onFiles}
      canSend={canSend}
      notice={notice}
      trailing={(mobile) => (
        <LiveMicButton
          // A phone's mic is in the conversation screen: back on the list it is released.
          active={mobile ? active && !onList : active}
          startRef={mobile ? micStart : undefined}
          onTranscript={onTranscript}
          onError={onMicError}
        />
      )}
      options={(close) => (
        <>
          <OptionRow label="Topic">
            <Select
              className="max-w-[60%]"
              value={override ?? ""}
              onChange={(event) => onOverride((event.target.value || undefined) as Domain | undefined)}
            >
              <option value="">Auto</option>
              {DOMAINS.map((domain) => (
                <option key={domain} value={domain}>
                  {domainLabel[domain]}
                </option>
              ))}
            </Select>
          </OptionRow>
          <OptionRow label="Search saved memories & records">
            <input
              type="checkbox"
              className="size-5 shrink-0 accent-local"
              checked={useMemory}
              onChange={(event) => onUseMemory(event.target.checked)}
            />
          </OptionRow>
          <OptionRow label="Model">
            <Select
              className="max-w-[60%]"
              value={composerTarget}
              disabled={pickerDisabled}
              onChange={(event) => onTarget(event.target.value as RouteTarget)}
            >
              <option value="auto">Auto</option>
              <option value="force_local">Local model</option>
              <option value="force_cloud" disabled={!cloudModel || spaceLocalOnly}>
                Cloud model
              </option>
            </Select>
          </OptionRow>
          <LocalModelSelect
            models={localModels}
            value={localModel}
            onChange={onLocalModel}
            hidden={target === "force_cloud"}
            wrap={(select) => <OptionRow label="Local model">{select}</OptionRow>}
          />
          <EffortSelect
            support={effortSupport}
            value={effort}
            onChange={onEffort}
            wrap={(select) => <OptionRow label="Thinking">{select}</OptionRow>}
          />
          <MemoButton
            wide
            busy={memo?.kind === "uploading"}
            onFile={(file) => {
              close();
              onSendMemo(file);
            }}
          />
        </>
      )}
    >
      <MemoButton busy={memo?.kind === "uploading"} onFile={onSendMemo} />
      <TopicPill
        draft={draft}
        start={turnStart}
        override={override}
        onOverride={onOverride}
        useMemory={useMemory}
        onUseMemory={onUseMemory}
        policy={policy}
        local={
          target === "force_local" ||
          !cloudModel ||
          attachedDomains.length > 0 ||
          spaceLocalOnly
        }
        attached={attachedDomains}
      />
      <Select
        look="ghost"
        aria-label="Model"
        value={composerTarget}
        disabled={pickerDisabled}
        onChange={(event) => onTarget(event.target.value as RouteTarget)}
      >
        <option value="auto">Auto</option>
        <option value="force_local">Local model</option>
        <option value="force_cloud" disabled={!cloudModel || spaceLocalOnly}>
          Cloud model
        </option>
      </Select>
      <LocalModelSelect
        models={localModels}
        value={localModel}
        onChange={onLocalModel}
        hidden={target === "force_cloud"}
      />
      <EffortSelect support={effortSupport} value={effort} onChange={onEffort} />
    </Composer>
  );
}
