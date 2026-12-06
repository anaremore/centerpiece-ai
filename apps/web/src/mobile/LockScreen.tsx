/**
 * The phone's foreground lock: covers the app whenever the `BiometricGate` is locked (cold start,
 * back from the background, idle timeout) and makes the app underneath inert. Unlocking is an
 * explicit tap that opens the system biometric prompt (`gate.unlock()`). Background sync never waits
 * on this. Loaded only with the mobile chunk.
 */

import { LockKeyhole } from "lucide-react";
import { useEffect, useState, useSyncExternalStore } from "react";
import { Button } from "../components/ui";

/** The part of `BiometricGate` the screen uses. */
export interface LockGate {
  isUnlocked(): boolean;
  unlock(): Promise<boolean>;
  subscribe(listener: (unlocked: boolean) => void): () => void;
}

export function LockScreen({ gate, appName, appRoot }: { gate: LockGate; appName: string; appRoot: HTMLElement | null }) {
  const unlocked = useSyncExternalStore(
    (onChange) => gate.subscribe(onChange),
    () => gate.isUnlocked(),
  );
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    // Nothing behind the lock can be focused, read out or tapped.
    if (appRoot) appRoot.inert = !unlocked;
    if (unlocked) setFailed(false);
    if (!unlocked) return;
    // Proactively poll `isUnlocked()` so foreground idle expiry locks without waiting for a touch.
    const timer = window.setInterval(() => {
      gate.isUnlocked();
    }, 15_000);
    return () => window.clearInterval(timer);
  }, [appRoot, gate, unlocked]);

  if (unlocked) return null;

  const unlock = () => {
    if (busy) return;
    setBusy(true);
    setFailed(false);
    void gate
      .unlock()
      .then(
        (ok) => setFailed(!ok),
        () => setFailed(true),
      )
      .finally(() => setBusy(false));
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="lock-title"
      className="fixed inset-0 z-[1000] flex flex-col items-center justify-center gap-4 bg-bg page-safe text-center"
    >
      <LockKeyhole aria-hidden="true" className="size-8 text-muted" />
      <h1 id="lock-title" className="text-base font-semibold text-text">
        {appName} is locked
      </h1>
      <Button look="primary" onClick={unlock} disabled={busy} autoFocus>
        {busy ? "Waiting…" : "Unlock"}
      </Button>
      {failed && (
        <p role="status" className="text-muted">
          Not unlocked. Try again.
        </p>
      )}
    </div>
  );
}
