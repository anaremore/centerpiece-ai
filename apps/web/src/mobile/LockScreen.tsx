/**
 * The phone's foreground lock: covers the app whenever the `BiometricGate` is locked (cold start,
 * back from the background, idle timeout) and makes the app underneath inert. Unlocking is an
 * explicit tap that opens the system biometric prompt (`gate.unlock()`). Background sync never waits
 * on this. Loaded only with the mobile chunk.
 *
 * Issue #94: coming back from the background, the prompt also opens by itself, once per resume
 * (see `AutoUnlock`); after a cancel or a failure the Unlock button is there, and nothing loops.
 */

import { LockKeyhole } from "lucide-react";
import { useEffect, useRef, useState, useSyncExternalStore } from "react";
import { Button } from "../components/ui";
import { AutoUnlock, type ResumeState } from "./autoUnlock";

/** The part of `BiometricGate` the screen uses. */
export interface LockGate {
  isUnlocked(): boolean;
  unlock(): Promise<boolean>;
  subscribe(listener: (unlocked: boolean) => void): () => void;
}

/** The app lifecycle the gate itself follows (`capacitorLifecycle`). */
export interface ResumeSource {
  subscribe(listener: (state: ResumeState) => void): () => void;
}

export function LockScreen({
  gate,
  appName,
  appRoot,
  lifecycle,
}: {
  gate: LockGate;
  appName: string;
  appRoot: HTMLElement | null;
  /** Issue #94: with it, a resume to the locked app opens the prompt by itself, once. */
  lifecycle?: ResumeSource;
}) {
  const unlocked = useSyncExternalStore(
    (onChange) => gate.subscribe(onChange),
    () => gate.isUnlocked(),
  );
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState(false);
  const auto = useRef<AutoUnlock>(null);
  auto.current ??= new AutoUnlock();
  /** In flight right now: a ref, so a resume and a tap in the same frame never open two prompts. */
  const prompting = useRef(false);

  const unlock = () => {
    if (prompting.current) return;
    prompting.current = true;
    auto.current?.promptStarted();
    setBusy(true);
    setFailed(false);
    void gate
      .unlock()
      .then(
        (ok) => setFailed(!ok),
        () => setFailed(true),
      )
      .finally(() => {
        prompting.current = false;
        auto.current?.promptSettled(performance.now());
        setBusy(false);
      });
  };
  const unlockRef = useRef(unlock);
  unlockRef.current = unlock;

  useEffect(() => {
    if (!lifecycle) return;
    let timer: number | undefined;
    const unsubscribe = lifecycle.subscribe((state) => {
      auto.current?.onLifecycle(state, performance.now());
      if (state !== "active") return;
      // After the gate's own listener has locked or kept the app, and the activity is in front.
      window.clearTimeout(timer);
      timer = window.setTimeout(() => {
        if (auto.current?.take(!gate.isUnlocked())) unlockRef.current();
      }, 0);
    });
    return () => {
      window.clearTimeout(timer);
      unsubscribe();
    };
  }, [gate, lifecycle]);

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
