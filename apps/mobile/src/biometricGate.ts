/**
 * Foreground lock: Face ID / Touch ID / Android BiometricPrompt before the UI is shown and before
 * every MCP write approval.
 *
 * Two lanes, on purpose:
 * - **Foreground UI and approvals** need a biometric check. The gate starts locked, locks again when
 *   the app goes to the background or sits idle past the timeout, and unlocks only on a verified
 *   result. Cancel, failure, a hardware error, a malformed answer or a timeout all leave it locked.
 * - **Background sync** does not go through the gate. The device key is readable after the first
 *   unlock since boot (`after_first_unlock_this_device_only`, see `nativeKeyStore.ts`), so the relay
 *   session can sync with no prompt. The gate protects what a person sees and approves, not the key.
 */

export interface NativeBiometricPlugin {
  /** Whether biometrics are enrolled and usable now. */
  isAvailable(): Promise<{ available: boolean }>;
  /** Shows the system prompt. Only `{ verified: true }` counts; anything else, or a throw, is a no. */
  verify(options: { reason: string; allowDeviceCredential: boolean }): Promise<{ verified: boolean }>;
}

/**
 * App lifecycle, mapped from `@capacitor/app`: `pause` → `"background"`, `resume` → `"active"`,
 * `appStateChange` with `isActive: false` → `"inactive"`.
 */
export type AppLifecycleState = "active" | "inactive" | "background";

export interface AppLifecycle {
  subscribe(listener: (state: AppLifecycleState) => void): () => void;
}

export class BiometricError extends Error {
  readonly code: "unavailable" | "denied";

  constructor(code: "unavailable" | "denied") {
    super(code === "unavailable" ? "Biometric unlock is not available on this device." : "Biometric check did not pass.");
    this.name = "BiometricError";
    this.code = code;
  }
}

export const DEFAULT_IDLE_TIMEOUT_MS = 5 * 60 * 1000;

export interface BiometricGateOptions {
  biometric: NativeBiometricPlugin;
  lifecycle: AppLifecycle;
  /** Shown in the system prompt. Comes from `brand.generated.json`, never hardcoded. */
  reason: string;
  idleTimeoutMs?: number;
  /** Monotonic milliseconds. */
  now?: () => number;
  /** Device passcode as a fallback in the system prompt. Off by default. */
  allowDeviceCredential?: boolean;
}

export class BiometricGate {
  readonly #biometric: NativeBiometricPlugin;
  readonly #reason: string;
  readonly #idleTimeoutMs: number;
  readonly #now: () => number;
  readonly #allowDeviceCredential: boolean;
  readonly #listeners = new Set<(unlocked: boolean) => void>();
  readonly #unsubscribe: () => void;

  #unlocked = false;
  #lastActivity = 0;
  /** Bumped on every lock, so a prompt that began before it can no longer unlock. */
  #generation = 0;
  #prompting: Promise<boolean> | null = null;
  /** System prompts on screen (unlock or approval). */
  #promptsOpen = 0;
  /** After `dispose()` no lifecycle event reaches the gate, so it must never open again. */
  #disposed = false;

  constructor(options: BiometricGateOptions) {
    const timeout = options.idleTimeoutMs ?? DEFAULT_IDLE_TIMEOUT_MS;
    if (!Number.isFinite(timeout) || timeout <= 0) throw new RangeError("idle timeout");
    this.#biometric = options.biometric;
    this.#reason = options.reason;
    this.#idleTimeoutMs = timeout;
    this.#now = options.now ?? (() => performance.now());
    this.#allowDeviceCredential = options.allowDeviceCredential ?? false;
    this.#unsubscribe = options.lifecycle.subscribe((state) => this.#onLifecycle(state));
  }

  #onLifecycle(state: AppLifecycleState) {
    if (state === "background") this.lock();
    // The system biometric sheet itself makes the app inactive; only lock if no prompt is up.
    else if (state === "inactive" && this.#promptsOpen === 0) this.lock();
    else if (state === "active") this.#expireIfIdle();
  }

  #expireIfIdle() {
    if (!this.#unlocked) return;
    const elapsed = this.#now() - this.#lastActivity;
    // A clock that went backwards counts as expired.
    if (!(elapsed >= 0 && elapsed < this.#idleTimeoutMs)) this.lock();
  }

  #set(unlocked: boolean) {
    if (this.#unlocked === unlocked) return;
    this.#unlocked = unlocked;
    for (const listener of this.#listeners) {
      try {
        listener(unlocked);
      } catch {
        // A listener's failure must not change the lock state.
      }
    }
  }

  /** Whether the UI may be shown now. Checks the idle timeout first. */
  isUnlocked(): boolean {
    this.#expireIfIdle();
    return this.#unlocked;
  }

  lock(): void {
    this.#generation++;
    this.#set(false);
  }

  /** Call on user interaction; resets the idle timer if still unlocked. */
  noteActivity(): void {
    if (this.isUnlocked()) this.#lastActivity = this.#now();
  }

  /** Whether the biometric hardware says it is usable. Never throws. */
  async #available(): Promise<boolean> {
    try {
      return (await this.#biometric.isAvailable())?.available === true;
    } catch {
      return false;
    }
  }

  /** The system prompt; `true` only for exactly `{ verified: true }`. Never throws. */
  async #verify(): Promise<boolean> {
    this.#promptsOpen++;
    try {
      const result = await this.#biometric.verify({
        reason: this.#reason,
        allowDeviceCredential: this.#allowDeviceCredential,
      });
      return result?.verified === true;
    } catch {
      return false;
    } finally {
      this.#promptsOpen--;
    }
  }

  /** `true` only for a verified result that no lock overtook. */
  async #prompt(): Promise<boolean> {
    const generation = this.#generation;
    if (!(await this.#available())) return false;
    // A lock while asking about availability: no prompt at all.
    if (generation !== this.#generation || this.#disposed) return false;
    return (await this.#verify()) && generation === this.#generation && !this.#disposed;
  }

  /** Asks for a biometric check if locked. Concurrent calls share one prompt. */
  async unlock(): Promise<boolean> {
    if (this.#disposed) return false;
    if (this.isUnlocked()) return true;
    const generation = this.#generation;
    this.#prompting ??= this.#prompt().finally(() => {
      this.#prompting = null;
    });
    const ok = (await this.#prompting) && generation === this.#generation && !this.#disposed;
    if (ok) {
      this.#lastActivity = this.#now();
      this.#set(true);
    }
    return ok && this.#unlocked;
  }

  /**
   * Before an MCP write approval is sent: the gate must be unlocked *and* a fresh biometric check
   * must pass, so an unlocked phone handed to someone else cannot approve. Throws `BiometricError`.
   */
  async requireBiometricForApproval(): Promise<void> {
    if (this.#disposed || !this.isUnlocked()) throw new BiometricError("denied");
    const generation = this.#generation;
    const available = await this.#available();
    // A lock while asking about availability: no prompt, no approval.
    if (generation !== this.#generation || this.#disposed) throw new BiometricError("denied");
    if (!available) throw new BiometricError("unavailable");
    const verified = await this.#verify();
    if (!verified || generation !== this.#generation || this.#disposed || !this.isUnlocked()) {
      throw new BiometricError("denied");
    }
    this.#lastActivity = this.#now();
  }

  subscribe(listener: (unlocked: boolean) => void): () => void {
    this.#listeners.add(listener);
    return () => this.#listeners.delete(listener);
  }

  dispose(): void {
    this.#disposed = true;
    this.#unsubscribe();
    this.#listeners.clear();
    this.lock();
  }
}
