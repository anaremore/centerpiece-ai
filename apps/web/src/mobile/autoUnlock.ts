/**
 * Issue #94: when the phone comes back from the background to a locked app, the system biometric
 * prompt opens by itself, once. A pure state machine, so `node --test` covers it without React.
 *
 * - Only a real resume arms it: `background` then `active`. The `inactive` the prompt itself
 *   causes never does, and neither does a `background` while a prompt is open or just closed (some
 *   systems pause the app under the prompt), so a cancelled or failed prompt never reopens itself.
 * - It fires at most once per resume; the Unlock button stays for another try.
 */

/** The lifecycle states the gate reports (see `biometricGate.ts`). */
export type ResumeState = "active" | "inactive" | "background";

/** A `background` this soon after a prompt closed is the prompt's own doing, not the user's. */
export const PROMPT_GRACE_MS = 1_500;

export class AutoUnlock {
  #backgrounded = false;
  #armed = false;
  #prompting = false;
  #settledAt = Number.NEGATIVE_INFINITY;

  /** Feeds one lifecycle change, at time `now` (ms). */
  onLifecycle(state: ResumeState, now: number): void {
    if (state === "background") {
      if (!this.#prompting && now - this.#settledAt >= PROMPT_GRACE_MS) this.#backgrounded = true;
    } else if (state === "active" && this.#backgrounded) {
      this.#backgrounded = false;
      this.#armed = true;
    }
  }

  /**
   * Whether to open the prompt now: true once per resume, while the app is locked and no prompt is
   * open. Taking it disarms it, whatever the prompt's outcome.
   */
  take(locked: boolean): boolean {
    if (!this.#armed) return false;
    this.#armed = false;
    if (!locked || this.#prompting) return false;
    return true;
  }

  /** A prompt (automatic or the button's) opened. */
  promptStarted(): void {
    this.#prompting = true;
    this.#armed = false;
  }

  /** The prompt closed, unlocked or not, at time `now`. */
  promptSettled(now: number): void {
    this.#prompting = false;
    this.#settledAt = now;
  }
}
