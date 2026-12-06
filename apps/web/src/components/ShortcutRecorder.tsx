import { RotateCcw, TriangleAlert } from "lucide-react";
import { useEffect, useState } from "react";
import { desktop, type ShortcutStatus } from "../api";
import { message as errorMessage } from "../hooks";
import { captureShortcut } from "../shortcut";

/**
 * The Quick Chat global shortcut as a small pill: click it and press a new combination to rebind
 * it live. Amber when another app (a launcher such as PowerToys Run) already owns it. Renders
 * nothing outside the desktop companion.
 */
export function ShortcutRecorder() {
  const [status, setStatus] = useState<ShortcutStatus | null>(null);
  const [capturing, setCapturing] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();

  useEffect(() => {
    if (!desktop.isDesktop) return;
    let current = true;
    const load = () =>
      void desktop.quickChatShortcut().then(
        (next) => current && setStatus(next),
        () => {},
      );
    load();
    // The spotlight window is pre-warmed: refresh whenever it is shown again.
    addEventListener("focus", load);
    return () => {
      current = false;
      removeEventListener("focus", load);
    };
  }, []);

  // A message outlives neither the next attempt nor a few seconds of reading.
  useEffect(() => {
    if (!error || capturing) return;
    const timer = setTimeout(() => setError(undefined), 6000);
    return () => clearTimeout(timer);
  }, [error, capturing]);

  async function apply(shortcut: string) {
    setCapturing(false);
    setBusy(true);
    try {
      setStatus(await desktop.setQuickChatShortcut(shortcut));
      setError(undefined);
    } catch (cause) {
      setError(errorMessage(cause));
    } finally {
      setBusy(false);
    }
  }

  useEffect(() => {
    if (!capturing) return;
    // Capture phase on `window`: runs before Quick Chat's own Escape handler (which hides the
    // window) and keeps the keys out of the composer.
    const onKeyDown = (event: KeyboardEvent) => {
      event.preventDefault();
      event.stopImmediatePropagation();
      if (event.repeat) return;
      const result = captureShortcut(event);
      switch (result.kind) {
        case "pending":
          return;
        case "cancel":
          setCapturing(false);
          setError(undefined);
          return;
        case "invalid":
          setError(result.message);
          return;
        case "shortcut":
          void apply(result.shortcut);
      }
    };
    const stop = () => setCapturing(false);
    addEventListener("keydown", onKeyDown, { capture: true });
    addEventListener("blur", stop);
    return () => {
      removeEventListener("keydown", onKeyDown, { capture: true });
      removeEventListener("blur", stop);
    };
  }, [capturing]);

  if (!status) return null;
  const conflict = !status.registered;
  const customized = status.shortcut !== status.default_shortcut;
  const hint = conflict
    ? `${status.conflict ?? `${status.shortcut} is not active`}. Click to choose another shortcut.`
    : `Opens Quick Chat from anywhere. Click to change.`;

  return (
    <div className="relative flex items-center gap-0.5">
      <button
        type="button"
        disabled={busy}
        onClick={() => {
          setError(undefined);
          setCapturing((on) => !on);
        }}
        aria-label={
          capturing ? "Press a new shortcut, or Esc to cancel" : `Quick Chat shortcut: ${status.shortcut}. ${hint}`
        }
        title={capturing ? undefined : hint}
        className={`inline-flex min-h-7 items-center gap-1 rounded-md border px-1.5 font-mono text-[11px] whitespace-nowrap transition-colors disabled:opacity-50 ${
          capturing
            ? "border-muted text-text"
            : conflict
              ? "border-ask/40 text-ask hover:border-ask"
              : "border-line text-muted hover:text-text"
        }`}
      >
        {conflict && !capturing && <TriangleAlert aria-hidden className="size-3" />}
        {capturing ? (
          <>
            Press shortcut…<span className="hidden @[560px]:inline"> (Esc to cancel)</span>
          </>
        ) : (
          status.shortcut
        )}
      </button>
      {customized && !capturing && (
        <button
          type="button"
          disabled={busy}
          onClick={() => void apply(status.default_shortcut)}
          aria-label={`Reset to ${status.default_shortcut}`}
          title={`Reset to ${status.default_shortcut}`}
          className="hidden size-7 items-center justify-center rounded-md text-muted @[520px]:flex transition-colors hover:text-text disabled:opacity-50"
        >
          <RotateCcw aria-hidden className="size-3" />
        </button>
      )}
      {error && (
        <p
          role="alert"
          className="absolute top-full right-0 z-10 mt-1 w-64 max-w-[calc(100vw-1.5rem)] rounded-md border border-line bg-panel px-2 py-1.5 text-xs text-ask shadow-lg"
        >
          {error}
        </p>
      )}
    </div>
  );
}
