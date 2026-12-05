import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  type AppLifecycle,
  type AppLifecycleState,
  BiometricError,
  BiometricGate,
  type NativeBiometricPlugin,
} from "./biometricGate.ts";

class FakeLifecycle implements AppLifecycle {
  readonly listeners = new Set<(state: AppLifecycleState) => void>();
  subscribe(listener: (state: AppLifecycleState) => void) {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }
  emit(state: AppLifecycleState) {
    for (const listener of this.listeners) listener(state);
  }
}

/** A biometric prompt the test answers by hand. */
class FakeBiometric implements NativeBiometricPlugin {
  available: unknown = true;
  prompts = 0;
  #pending: Array<{ resolve: (value: unknown) => void; reject: (error: unknown) => void }> = [];
  onPrompt: (() => void) | null = null;

  availability: Promise<void> | null = null;
  async isAvailable() {
    if (this.availability) await this.availability;
    if (this.available instanceof Error) throw this.available;
    return { available: this.available as boolean };
  }
  /** Answer every prompt with success at once, so a wrongly allowed prompt fails fast, not by timeout. */
  autoVerify = false;
  verify() {
    this.prompts++;
    this.onPrompt?.();
    if (this.autoVerify) return Promise.resolve({ verified: true });
    return new Promise<{ verified: boolean }>((resolve, reject) => {
      this.#pending.push({ resolve: resolve as (value: unknown) => void, reject });
    });
  }
  answer(value: unknown) {
    this.#pending.shift()!.resolve(value);
  }
  fail(error: unknown) {
    this.#pending.shift()!.reject(error);
  }
}

const tick = () => new Promise((resolve) => setImmediate(resolve));

function setup(idleTimeoutMs = 1000) {
  const lifecycle = new FakeLifecycle();
  const biometric = new FakeBiometric();
  let time = 10_000;
  const gate = new BiometricGate({ biometric, lifecycle, reason: "Unlock", idleTimeoutMs, now: () => time });
  return {
    lifecycle,
    biometric,
    gate,
    advance: (ms: number) => {
      time += ms;
    },
  };
}

async function unlocked(env: ReturnType<typeof setup>) {
  const result = env.gate.unlock();
  await tick();
  env.biometric.answer({ verified: true });
  assert.equal(await result, true);
}

describe("BiometricGate", () => {
  it("starts locked and unlocks only on exactly { verified: true }", async () => {
    const env = setup();
    assert.equal(env.gate.isUnlocked(), false);
    await unlocked(env);
    assert.equal(env.gate.isUnlocked(), true);
  });

  it("never unlocks on cancel, failure, hardware error or a malformed answer", async () => {
    const answers: unknown[] = [
      { verified: false },
      { verified: "true" },
      { verified: 1 },
      {},
      null,
      undefined,
      "verified",
    ];
    for (const answer of answers) {
      const env = setup();
      const result = env.gate.unlock();
      await tick();
      env.biometric.answer(answer);
      assert.equal(await result, false, JSON.stringify(answer));
      assert.equal(env.gate.isUnlocked(), false);
    }
    for (const error of [new Error("user cancel"), new Error("lockout"), "hardware"]) {
      const env = setup();
      const result = env.gate.unlock();
      await tick();
      env.biometric.fail(error);
      assert.equal(await result, false);
      assert.equal(env.gate.isUnlocked(), false);
    }
  });

  it("does not prompt and stays locked when biometrics are unavailable", async () => {
    for (const available of [false, undefined, "yes", new Error("no hardware")]) {
      const env = setup();
      env.biometric.available = available;
      assert.equal(await env.gate.unlock(), false);
      assert.equal(env.biometric.prompts, 0);
      assert.equal(env.gate.isUnlocked(), false);
    }
  });

  it("locks when the app goes to the background", async () => {
    const env = setup();
    await unlocked(env);
    env.lifecycle.emit("background");
    assert.equal(env.gate.isUnlocked(), false);
  });

  it("locks when inactive, except while its own system prompt is on screen", async () => {
    const env = setup();
    // The Face ID sheet makes the app inactive; that must not cancel the unlock it belongs to.
    env.biometric.onPrompt = () => env.lifecycle.emit("inactive");
    const result = env.gate.unlock();
    await tick();
    env.biometric.answer({ verified: true });
    assert.equal(await result, true);
    env.biometric.onPrompt = null;
    env.lifecycle.emit("inactive");
    assert.equal(env.gate.isUnlocked(), false);
  });

  it("ignores a success that arrives after the app went to the background", async () => {
    const env = setup();
    const result = env.gate.unlock();
    await tick();
    env.lifecycle.emit("background");
    env.biometric.answer({ verified: true });
    assert.equal(await result, false);
    assert.equal(env.gate.isUnlocked(), false);
  });

  it("locks after the idle timeout, and activity keeps it open", async () => {
    const env = setup(1000);
    await unlocked(env);
    env.advance(900);
    env.gate.noteActivity();
    env.advance(900);
    assert.equal(env.gate.isUnlocked(), true);
    env.advance(100);
    assert.equal(env.gate.isUnlocked(), false);
    env.gate.noteActivity();
    assert.equal(env.gate.isUnlocked(), false, "activity does not reopen a locked gate");
  });

  it("checks the idle timeout on resume and treats a clock going backwards as expired", async () => {
    const env = setup(1000);
    await unlocked(env);
    env.advance(5000);
    const seen: boolean[] = [];
    env.gate.subscribe((open) => seen.push(open));
    env.lifecycle.emit("active");
    assert.deepEqual(seen, [false]);

    const back = setup(1000);
    await unlocked(back);
    back.advance(-1);
    assert.equal(back.gate.isUnlocked(), false);
  });

  it("shares one prompt between concurrent unlocks", async () => {
    const env = setup();
    const a = env.gate.unlock();
    const b = env.gate.unlock();
    await tick();
    assert.equal(env.biometric.prompts, 1);
    env.biometric.answer({ verified: true });
    assert.deepEqual(await Promise.all([a, b]), [true, true]);
  });

  it("requires an unlocked gate and a fresh check for every approval", async () => {
    const env = setup();
    await assert.rejects(env.gate.requireBiometricForApproval(), (e) => e instanceof BiometricError && e.code === "denied");
    assert.equal(env.biometric.prompts, 0);

    await unlocked(env);
    const approve = env.gate.requireBiometricForApproval();
    await tick();
    env.biometric.answer({ verified: true });
    await approve;
    assert.equal(env.biometric.prompts, 2, "one prompt to unlock, a fresh one to approve");

    const denied = env.gate.requireBiometricForApproval();
    await tick();
    env.biometric.answer({ verified: false });
    await assert.rejects(denied, (e) => e instanceof BiometricError && e.code === "denied");

    const failed = env.gate.requireBiometricForApproval();
    await tick();
    env.biometric.fail(new Error("lockout"));
    await assert.rejects(failed, (e) => e instanceof BiometricError && e.code === "denied");

    const backgrounded = env.gate.requireBiometricForApproval();
    await tick();
    env.lifecycle.emit("background");
    env.biometric.answer({ verified: true });
    await assert.rejects(backgrounded, (e) => e instanceof BiometricError && e.code === "denied");

    const fresh = setup();
    await unlocked(fresh);
    fresh.biometric.available = false;
    await assert.rejects(fresh.gate.requireBiometricForApproval(), (e) => e instanceof BiometricError && e.code === "unavailable");
  });

  it("stays locked after dispose and stops listening", async () => {
    const env = setup();
    await unlocked(env);
    env.gate.dispose();
    assert.equal(env.gate.isUnlocked(), false);
    assert.equal(env.lifecycle.listeners.size, 0);
  });

  it("never opens again after dispose", async () => {
    const env = setup();
    await unlocked(env);
    env.gate.dispose();
    env.biometric.autoVerify = true;
    assert.equal(await env.gate.unlock(), false);
    assert.equal(env.gate.isUnlocked(), false);
    await assert.rejects(env.gate.requireBiometricForApproval(), (e) => e instanceof BiometricError && e.code === "denied");
    assert.equal(env.biometric.prompts, 1, "no prompt after dispose");

    // Disposed while an unlock prompt is up: a late success does not open it.
    const late = setup();
    const result = late.gate.unlock();
    await tick();
    late.gate.dispose();
    late.biometric.answer({ verified: true });
    assert.equal(await result, false);
    assert.equal(late.gate.isUnlocked(), false);
  });

  it("does not prompt when a lock arrives while availability is being checked", async () => {
    let release!: () => void;
    const env = setup();
    env.biometric.availability = new Promise((resolve) => (release = resolve));
    env.biometric.autoVerify = true;
    const result = env.gate.unlock();
    await tick();
    env.lifecycle.emit("background");
    release();
    assert.equal(await result, false);
    assert.equal(env.biometric.prompts, 0);
    assert.equal(env.gate.isUnlocked(), false);

    const approval = setup();
    await unlocked(approval);
    approval.biometric.availability = new Promise((resolve) => (release = resolve));
    approval.biometric.autoVerify = true;
    const approve = approval.gate.requireBiometricForApproval();
    await tick();
    approval.gate.lock();
    release();
    await assert.rejects(approve, (e) => e instanceof BiometricError && e.code === "denied");
    assert.equal(approval.biometric.prompts, 1, "only the unlock prompt, none for the approval");
  });

  it("refuses a nonsensical idle timeout", () => {
    for (const idleTimeoutMs of [0, -1, Number.NaN, Infinity]) {
      assert.throws(
        () =>
          new BiometricGate({ biometric: new FakeBiometric(), lifecycle: new FakeLifecycle(), reason: "x", idleTimeoutMs }),
        RangeError,
      );
    }
  });
});
