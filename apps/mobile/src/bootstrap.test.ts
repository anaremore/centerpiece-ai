import assert from "node:assert/strict";
import { describe, it } from "node:test";
import type { DeviceKeyStore } from "../../web/src/relay/keyStore.ts";
import {
  type AndroidNotification,
  HEALTH_STATE_NAME,
  type HealthKitSample,
  InMemoryKeyValueFileStorage,
  type OutboxDelivery,
  type SendOutcome,
  type HealthMetricItem,
  type SharedContent,
  utcDays,
} from "../../../packages/mobile-bridge/src/index.ts";
import type { AppLifecycle, NativeBiometricPlugin } from "./biometricGate.ts";
import {
  BRIDGE_PLUGIN_NAMES,
  type MobileCompanionOptions,
  type PrivacyEvent,
  startMobileCompanion,
} from "./bootstrap.ts";
import { OUTBOX_KEY_NAME } from "./outboxKey.ts";
import { PLUGIN_NAMES } from "./runtime.ts";

const T0 = Date.parse("2026-12-01T12:00:00Z");
const MINUTE = 60_000;
const BRAND = { display_name: "Example", bundle_id: "org.example.app" };

class Clock {
  t = T0;
  now = () => this.t;
}

class Events {
  readonly listeners = new Set<(event: PrivacyEvent) => void>();
  subscribe = (listener: (event: PrivacyEvent) => void) => {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  };
  emit(event: PrivacyEvent) {
    for (const listener of this.listeners) listener(event);
  }
}

function fakes(clock: Clock) {
  const log: string[] = [];
  const storage = {
    values: new Map<string, string>(),
    isAvailable: async () => ({ available: true }),
    get: async ({ key }: { key: string }) => ({ value: storage.values.get(key) ?? null }),
    set: async ({ key, value }: { key: string; value: string }) => void storage.values.set(key, value),
    remove: async ({ key }: { key: string }) => {
      log.push("keystore.remove");
      storage.values.delete(key);
    },
  };
  const biometricCalls = { isAvailable: 0, verify: 0 };
  const biometric: NativeBiometricPlugin = {
    isAvailable: async () => {
      biometricCalls.isAvailable++;
      return { available: true };
    },
    verify: async () => {
      biometricCalls.verify++;
      return { verified: true };
    },
  };
  const shares: SharedContent[] = [];
  const share = {
    gate: null as Promise<void> | null,
    entered: null as (() => void) | null,
    consumePending: async () => {
      // Taken from the native side first, as a real handoff would be, then delayed.
      const taken = shares.splice(0);
      share.entered?.();
      if (share.gate) await share.gate;
      return { shares: taken };
    },
    clearPending: async () => {
      log.push("share.clear");
      shares.splice(0);
    },
  };
  const posted: AndroidNotification[] = [];
  const notifications = {
    allowed: [] as string[][],
    setAllowedPackages: async ({ packages }: { packages: string[] }) => {
      log.push(`notifications.allow:${packages.join(",")}`);
      notifications.allowed.push(packages);
    },
    gate: null as Promise<void> | null,
    entered: null as (() => void) | null,
    drain: async () => {
      const taken = posted.splice(0);
      notifications.entered?.();
      if (notifications.gate) await notifications.gate;
      return { notifications: taken };
    },
    clear: async () => {
      log.push("notifications.clear");
      posted.splice(0);
    },
  };
  const samples: HealthKitSample[] = [];
  const healthKit = {
    queried: [] as Array<{ type: string; since: number }>,
    isAvailable: async () => ({ available: true }),
    querySamples: async (query: { type: string; since: number }) => {
      healthKit.queried.push(query);
      return { samples: samples.filter((s) => s.type === query.type) };
    },
  };
  return {
    log,
    storage,
    biometric,
    biometricCalls,
    shares,
    share,
    posted,
    notifications,
    samples,
    healthKit: healthKit as typeof healthKit | null,
    healthConnect: null as HealthConnectFake | null,
    clock,
  };
}

/** The Android `HealthConnect` shim: records by type, `granted` read permissions. */
function healthConnectFake() {
  const fake = {
    records: [] as Array<Record<string, unknown> & { recordType: string }>,
    granted: [] as string[],
    grantOnRequest: [] as string[],
    reads: [] as Array<{ sinceIso: string; recordTypes: string[]; limit: number }>,
    requests: 0,
    isAvailable: async () => ({ available: true }),
    checkPermissions: async () => ({ granted: [...fake.granted] }),
    requestPermissions: async () => {
      fake.requests++;
      fake.granted = [...new Set([...fake.granted, ...fake.grantOnRequest])];
      return { granted: [...fake.granted] };
    },
    readDelta: async (options: { sinceIso: string; recordTypes: string[]; limit: number }) => {
      fake.reads.push(options);
      const since = Date.parse(options.sinceIso);
      const timeOf = (r: Record<string, unknown>) => Number(r.time ?? r.startTime);
      const out = fake.records
        .filter((r) => options.recordTypes.includes(r.recordType) && fake.granted.includes(r.recordType))
        .filter((r) => timeOf(r) >= since)
        .sort((a, b) => timeOf(a) - timeOf(b));
      return { records: out.slice(0, options.limit), hasMore: out.length > options.limit };
    },
  };
  return fake;
}
type HealthConnectFake = ReturnType<typeof healthConnectFake>;

type Fakes = ReturnType<typeof fakes>;

async function start(f: Fakes, overrides: Partial<MobileCompanionOptions> = {}, native = true) {
  const events = new Events();
  const registered: DeviceKeyStore[] = [];
  const lifecycle: AppLifecycle = { subscribe: () => () => {} };
  const companion = await startMobileCompanion({
    bridge: {
      isNativePlatform: () => native,
      Plugins: {
        [PLUGIN_NAMES.secureStorage]: f.storage,
        [PLUGIN_NAMES.biometric]: f.biometric,
        [BRIDGE_PLUGIN_NAMES.share]: f.share,
        [BRIDGE_PLUGIN_NAMES.notifications]: f.notifications,
        ...(f.healthKit ? { [BRIDGE_PLUGIN_NAMES.healthKit]: f.healthKit } : {}),
        ...(f.healthConnect ? { [BRIDGE_PLUGIN_NAMES.healthConnect]: f.healthConnect } : {}),
      },
    },
    lifecycle,
    register: (store) => {
      f.log.push("register");
      registered.push(store);
    },
    brand: BRAND,
    privacyEvents: events,
    startWebApp: () => {
      f.log.push("startWebApp");
    },
    now: f.clock.now,
    ...overrides,
  });
  return { companion, events, registered };
}

function shareAt(url: string, at: number): SharedContent {
  return { url, title: "A page", sharedAt: at };
}

const failing = async (): Promise<SendOutcome> => ({ ok: false, error: "relay_unreachable" });

function collecting() {
  const sent: OutboxDelivery[] = [];
  const send = async (delivery: OutboxDelivery): Promise<SendOutcome> => {
    sent.push(delivery);
    return { ok: true };
  };
  return { sent, send };
}

describe("startMobileCompanion: start order", () => {
  it("registers the native key store before the web app starts", async () => {
    const f = fakes(new Clock());
    const { registered, companion } = await start(f);
    assert.equal(registered.length, 1);
    assert.equal(registered[0], companion.runtime.keyStore);
    assert.ok(f.log.indexOf("register") >= 0 && f.log.indexOf("register") < f.log.indexOf("startWebApp"));
  });

  it("pushes an empty notification allowlist to the native service before the web app starts", async () => {
    const f = fakes(new Clock());
    await start(f);
    assert.deepEqual(f.notifications.allowed, [[]]);
    assert.ok(f.log.indexOf("notifications.allow:") < f.log.indexOf("startWebApp"));
  });

  it("outside a native shell only starts the web app", async () => {
    const f = fakes(new Clock());
    const { companion, registered, events } = await start(f, {}, false);
    assert.deepEqual(registered, []);
    assert.equal(companion.outbox, null);
    assert.equal(events.listeners.size, 0);
    assert.deepEqual(f.log, ["startWebApp"]);
  });

  it("still starts the web app when the outbox key cannot be had, and queues nothing", async () => {
    const f = fakes(new Clock());
    f.shares.push(shareAt("https://example.org/a", T0));
    const { companion } = await start(f, {
      outboxKey: async () => {
        throw new Error("keystore down");
      },
    });
    assert.ok(f.log.includes("startWebApp"));
    assert.equal(companion.outbox, null);
    const result = await companion.syncInBackground(collecting().send);
    assert.equal(result.queued, 0);
    assert.equal(result.errors.drain, "outbox_unavailable");
    assert.equal(f.shares.length, 1, "nothing was taken from the native side");
  });

  it("refuses an extractable outbox key", async () => {
    const f = fakes(new Clock());
    const extractable = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
    const { companion } = await start(f, { outboxKey: async () => extractable });
    assert.equal(companion.outbox, null);
  });
});

describe("startMobileCompanion: background sync is separate from the biometric gate", () => {
  it("ingests and delivers with the gate locked, without asking for biometrics", async () => {
    const f = fakes(new Clock());
    const { companion } = await start(f);
    assert.equal(companion.runtime.gate!.isUnlocked(), false);
    f.shares.push(shareAt("https://example.org/a", T0));
    const { sent, send } = collecting();
    const result = await companion.syncInBackground(send);
    assert.equal(result.queued, 1);
    assert.equal(result.drain?.sent, 1);
    assert.equal(sent.length, 1);
    assert.deepEqual(f.biometricCalls, { isAvailable: 0, verify: 0 });
    assert.equal(companion.runtime.gate!.isUnlocked(), false);
  });

  it("does not run two syncs at once", async () => {
    const f = fakes(new Clock());
    const { companion } = await start(f);
    const { send } = collecting();
    const a = companion.syncInBackground(send);
    const b = companion.syncInBackground(send);
    assert.equal(a, b);
    await a;
  });

  it("queues HealthKit samples and asks only for what is new next time", async () => {
    const clock = new Clock();
    const f = fakes(clock);
    f.samples.push({ type: "steps", uuid: "A1", startDate: T0 - 60 * MINUTE, endDate: T0 - 30 * MINUTE, count: 1200 });
    const { companion } = await start(f);
    const first = await companion.syncInBackground(failing);
    assert.equal(first.queued, 1);
    assert.deepEqual(
      f.healthKit!.queried.map((q) => q.type),
      ["steps", "sleep", "resting_heart_rate", "workout"],
    );
    const hk = f.healthKit!;
    assert.ok(hk.queried.every((q) => q.since === 0));
    hk.queried.length = 0;
    clock.t += 10 * MINUTE;
    const second = await companion.syncInBackground(failing);
    assert.equal(second.queued, 0, "a resent sample is a duplicate");
    const steps = hk.queried.find((q) => q.type === "steps")!;
    assert.ok(steps.since > 0, "steps are asked for from their watermark");
    assert.equal(hk.queried.find((q) => q.type === "sleep")!.since, 0);
  });
});

describe("startMobileCompanion: notifications are default deny", () => {
  const chat = (at: number): AndroidNotification => ({
    packageName: "org.example.chat",
    key: "0|org.example.chat|1",
    postTime: at,
    title: "Sam",
    text: "Lunch at noon?",
  });

  it("queues nothing without an allowlist, even if the native side forwards something", async () => {
    const f = fakes(new Clock());
    const { companion } = await start(f);
    f.posted.push(chat(T0));
    const result = await companion.syncInBackground(failing);
    assert.equal(result.queued, 0);
    assert.equal(f.posted.length, 0, "the buffer is drained and dropped");
  });

  it("queues allowlisted packages and tells the native service", async () => {
    const f = fakes(new Clock());
    const { companion } = await start(f);
    await companion.setNotificationAllowlist(["org.example.chat"]);
    assert.deepEqual(f.notifications.allowed.at(-1), ["org.example.chat"]);
    f.posted.push(chat(T0));
    assert.equal((await companion.syncInBackground(failing)).queued, 1);
  });

  it("never ingests its own notifications", async () => {
    const f = fakes(new Clock());
    const { companion } = await start(f);
    await companion.setNotificationAllowlist([BRAND.bundle_id]);
    f.posted.push({ ...chat(T0), packageName: BRAND.bundle_id, key: "k" });
    assert.equal((await companion.syncInBackground(failing)).queued, 0);
  });

  it("refuses an allowlist that is not package names", async () => {
    const f = fakes(new Clock());
    const { companion } = await start(f);
    for (const bad of [["*"], [""], ["org.example.chat", "x y"], ["a"]]) {
      await assert.rejects(companion.setNotificationAllowlist(bad), RangeError);
    }
    assert.deepEqual(f.notifications.allowed, [[]]);
  });
});

describe("startMobileCompanion: privacy events wipe the phone", () => {
  it("forget_recent wipes queued entries inside the window and keeps older ones", async () => {
    const clock = new Clock();
    const f = fakes(clock);
    const { companion, events } = await start(f);
    f.shares.push(shareAt("https://example.org/old", clock.t));
    await companion.syncInBackground(failing);
    clock.t += 2 * 60 * MINUTE;
    f.shares.push(shareAt("https://example.org/new", clock.t));
    await companion.syncInBackground(failing);
    assert.equal((await companion.outbox!.pending()).length, 2);

    clock.t += MINUTE;
    events.emit({ type: "forget_recent", windowMs: 15 * MINUTE });
    await companion.wipesSettled();
    const left = await companion.outbox!.pending();
    assert.equal(left.length, 1);
    assert.equal(left[0]!.createdAt, T0);
    assert.ok(f.log.includes("share.clear") && f.log.includes("notifications.clear"));
  });

  it("unpair wipes the outbox, the device key, the native buffers and the allowlist, and locks the gate", async () => {
    const f = fakes(new Clock());
    const { companion, events } = await start(f);
    f.storage.values.set("device_pairing.v1", "x");
    await companion.setNotificationAllowlist(["org.example.chat"]);
    assert.equal(await companion.runtime.gate!.unlock(), true);
    f.shares.push(shareAt("https://example.org/a", T0));
    await companion.syncInBackground(failing);
    assert.equal((await companion.outbox!.pending()).length, 1);

    events.emit({ type: "unpair" });
    await companion.wipesSettled();
    assert.equal((await companion.outbox!.pending()).length, 0);
    assert.equal(f.storage.values.size, 0);
    assert.ok(f.log.includes("keystore.remove"));
    assert.deepEqual(f.notifications.allowed.at(-1), []);
    assert.equal(companion.runtime.gate!.isUnlocked(), false);
  });

  it("an ingest that began before a wipe queues nothing after it", async () => {
    const f = fakes(new Clock());
    const { companion, events } = await start(f);
    let release!: () => void;
    f.share.gate = new Promise((resolve) => (release = resolve));
    const handedOver = new Promise<void>((resolve) => (f.share.entered = resolve));
    f.shares.push(shareAt("https://example.org/a", T0));
    const sync = companion.syncInBackground(failing);
    // The share has left the native side and is on its way to the outbox when the wipe hits.
    await handedOver;
    events.emit({ type: "unpair" });
    await companion.wipesSettled();
    release();
    await sync;
    assert.equal((await companion.outbox!.pending()).length, 0);
  });

  it("reports a wipe that failed instead of claiming success", async () => {
    const f = fakes(new Clock());
    f.storage.remove = async () => {
      throw new Error("keystore down");
    };
    const { companion } = await start(f);
    await assert.rejects(companion.unpair(), { name: "CompanionError", code: "wipe_failed" });
  });

  it("refuses a bad forget window", async () => {
    const f = fakes(new Clock());
    const { companion } = await start(f);
    for (const bad of [Number.NaN, -1, Number.POSITIVE_INFINITY]) {
      await assert.rejects(companion.forgetRecent(bad), RangeError);
    }
  });

  it("stops listening after dispose", async () => {
    const f = fakes(new Clock());
    const { companion, events } = await start(f);
    f.shares.push(shareAt("https://example.org/a", T0));
    await companion.syncInBackground(failing);
    companion.dispose();
    assert.equal(events.listeners.size, 0);
    events.emit({ type: "unpair" });
    await companion.wipesSettled();
    assert.equal((await companion.outbox!.pending()).length, 1);
  });
});

/** Holds every `crypto.subtle.encrypt` until released, so a wipe can land mid-seal. */
function holdEncryption() {
  const subtle = crypto.subtle as SubtleCrypto & { encrypt: SubtleCrypto["encrypt"] };
  const original = subtle.encrypt;
  let release!: () => void;
  const gate = new Promise<void>((resolve) => (release = resolve));
  let entered!: () => void;
  const sealing = new Promise<void>((resolve) => (entered = resolve));
  Object.defineProperty(subtle, "encrypt", {
    configurable: true,
    writable: true,
    value: async (...args: Parameters<SubtleCrypto["encrypt"]>) => {
      entered();
      await gate;
      return original.apply(subtle, args);
    },
  });
  return {
    sealing,
    release,
    restore: () => {
      delete (subtle as unknown as Record<string, unknown>).encrypt;
    },
  };
}

describe("startMobileCompanion: wipes during sealing (B1)", () => {
  for (const event of [{ type: "forget_recent", windowMs: 15 * MINUTE }, { type: "unpair" }] as PrivacyEvent[]) {
    it(`${event.type} mid-enqueue: the entry is never stored and nothing is drained`, async () => {
      const f = fakes(new Clock());
      const { companion, events } = await start(f);
      f.shares.push(shareAt("https://example.org/mid-seal", T0));
      const { sent, send } = collecting();
      const hold = holdEncryption();
      try {
        const sync = companion.syncInBackground(send);
        await hold.sealing;
        events.emit(event);
        await companion.wipesSettled();
        hold.release();
        const result = await sync;
        assert.equal(result.queued, 0);
        assert.equal(result.interrupted, true);
        assert.equal(result.drain, null);
      } finally {
        hold.restore();
      }
      assert.equal((await companion.outbox!.pending()).length, 0);
      assert.equal(sent.length, 0);
    });
  }

  it("a forget during the last ingest step stops the sync before it drains older entries", async () => {
    const clock = new Clock();
    const f = fakes(clock);
    const { companion, events } = await start(f);
    f.shares.push(shareAt("https://example.org/old", clock.t));
    await companion.syncInBackground(failing);
    clock.t += 2 * 60 * MINUTE;
    let release!: () => void;
    // Notifications are the last step before the drain.
    f.notifications.gate = new Promise((resolve) => (release = resolve));
    const handedOver = new Promise<void>((resolve) => (f.notifications.entered = resolve));
    const { sent, send } = collecting();
    const sync = companion.syncInBackground(send);
    await handedOver;
    events.emit({ type: "forget_recent", windowMs: 15 * MINUTE });
    await companion.wipesSettled();
    release();
    const result = await sync;
    assert.equal(result.interrupted, true);
    assert.equal(sent.length, 0);
    assert.equal((await companion.outbox!.pending()).length, 1, "the old entry waits for the next sync");
  });
});

describe("startMobileCompanion: forget-recent and health deltas (S1)", () => {
  it("never re-sends health samples dated inside a forgotten window, but sends newer ones", async () => {
    const clock = new Clock();
    const f = fakes(clock);
    f.samples.push({ type: "steps", uuid: "IN-WINDOW", startDate: T0 - 10 * MINUTE, endDate: T0 - 5 * MINUTE, count: 300 });
    const { companion, events } = await start(f);
    const first = collecting();
    await companion.syncInBackground(first.send);
    assert.equal(first.sent.length, 1);

    events.emit({ type: "forget_recent", windowMs: 15 * MINUTE });
    await companion.wipesSettled();

    clock.t += 10 * MINUTE;
    f.samples.push({ type: "steps", uuid: "AFTER", startDate: T0 + 2 * MINUTE, endDate: T0 + 8 * MINUTE, count: 500 });
    const second = collecting();
    const result = await companion.syncInBackground(second.send);
    assert.equal(result.queued, 1, "only the sample dated after the forget");
    const ids = second.sent.flatMap((d) => (d.payload.kind === "companion_ingest" ? d.payload.batch.items.map((i) => i.external_id) : []));
    assert.equal(ids.length, 1);
    assert.ok(ids[0]!.includes("AFTER"), "the in-window sample is not sent again");
  });
});

describe("startMobileCompanion: unpair steps are isolated (N1)", () => {
  it("clears the notification buffer even if resetting the allowlist fails", async () => {
    const f = fakes(new Clock());
    const { companion } = await start(f);
    f.notifications.setAllowedPackages = async () => {
      throw new Error("service gone");
    };
    await assert.rejects(companion.unpair(), { code: "wipe_failed" });
    assert.ok(f.log.includes("notifications.clear"));
  });
});

describe("startMobileCompanion: persistent outbox and health state (#16c)", () => {
  const MARKER = "https://example.org/secret-path-5be1";

  /** Starts the companion over a "disk" that outlives it; `restart` disposes and starts a new one. */
  async function persistent(clock = new Clock()) {
    const f = fakes(clock);
    const files = new InMemoryKeyValueFileStorage();
    const first = await start(f, { persistentStorage: files });
    let current = first;
    return {
      f,
      files,
      clock,
      get companion() {
        return current.companion;
      },
      get events() {
        return current.events;
      },
      async restart() {
        current.companion.dispose();
        current = await start(f, { persistentStorage: files });
        return current.companion;
      },
    };
  }

  const stepsSample = (uuid: string, end: number): HealthKitSample => ({
    type: "steps",
    uuid,
    startDate: end - 5 * MINUTE,
    endDate: end,
    count: 300,
  });

  const sentIds = (sent: OutboxDelivery[]) =>
    sent.flatMap((d) => (d.payload.kind === "companion_ingest" ? d.payload.batch.items.map((i) => i.external_id) : []));

  it("keeps the outbox key in secure storage, non-extractable, and reuses it after a restart", async () => {
    const p = await persistent();
    const stored = p.f.storage.values.get(OUTBOX_KEY_NAME);
    assert.match(stored ?? "", /^k1\./);
    p.f.shares.push(shareAt("https://example.org/a", T0));
    await p.companion.syncInBackground(failing);
    await p.restart();
    assert.equal(p.f.storage.values.get(OUTBOX_KEY_NAME), stored, "the same key, not a new one");
    assert.equal((await p.companion.outbox!.pending()).length, 1, "nothing was wiped as stale");
  });

  it("queued batches survive a restart and drain afterwards", async () => {
    const p = await persistent();
    p.f.shares.push(shareAt(MARKER, T0));
    const offline = await p.companion.syncInBackground(failing);
    assert.equal(offline.queued, 1);
    assert.equal(offline.drain?.remaining, 1);

    const after = await p.restart();
    assert.equal((await after.outbox!.pending()).length, 1);
    const { sent, send } = collecting();
    const result = await after.syncInBackground(send);
    assert.equal(result.drain?.sent, 1);
    assert.equal(sent.length, 1);
    const item = sent[0]!.payload.kind === "companion_ingest" ? sent[0]!.payload.batch.items[0] : undefined;
    assert.ok(item && "url" in item && item.url === MARKER);
  });

  it("writes nothing readable: no shared URL on disk", async () => {
    const p = await persistent();
    p.f.shares.push(shareAt(MARKER, T0));
    p.f.samples.push(stepsSample("DISK", T0 - 10 * MINUTE));
    await p.companion.syncInBackground(failing);
    const disk = p.files.snapshot();
    assert.ok(disk.size >= 2);
    for (const [name, bytes] of disk) {
      for (const needle of [MARKER, "DISK", "healthkit:steps"]) {
        assert.ok(!Buffer.from(bytes).includes(Buffer.from(needle)), `${name} holds ${needle}`);
      }
    }
  });

  it("health watermarks survive a restart: the next sync asks only for what is new", async () => {
    const p = await persistent();
    p.f.samples.push(stepsSample("W1", T0 - 30 * MINUTE));
    await p.companion.syncInBackground(collecting().send);
    await p.restart();
    p.f.healthKit!.queried.length = 0;
    await p.companion.syncInBackground(collecting().send);
    const steps = p.f.healthKit!.queried.find((q) => q.type === "steps")!;
    assert.ok(steps.since > 0, "steps resume from their persisted watermark, not from zero");
  });

  it("the forget cutoff survives a restart: forgotten samples are never sent again", async () => {
    const clock = new Clock();
    const p = await persistent(clock);
    p.f.samples.push(stepsSample("IN-WINDOW", T0 - 5 * MINUTE));
    const first = collecting();
    await p.companion.syncInBackground(first.send);
    assert.equal(first.sent.length, 1);

    p.events.emit({ type: "forget_recent", windowMs: 15 * MINUTE });
    await p.companion.wipesSettled();

    // The OS kills the app; it comes back later and the shim re-reads its overlap window.
    clock.t += 10 * MINUTE;
    await p.restart();
    p.f.samples.push(stepsSample("AFTER", T0 + 8 * MINUTE));
    const second = collecting();
    await p.companion.syncInBackground(second.send);
    const ids = sentIds(second.sent);
    assert.equal(ids.length, 1);
    assert.ok(ids[0]!.includes("AFTER"), "the forgotten sample stays forgotten after a restart");
  });

  it("unpair erases the persisted entries, the health state and the outbox key", async () => {
    const p = await persistent();
    p.f.storage.values.set("device_pairing.v1", "x");
    p.f.shares.push(shareAt(MARKER, T0));
    p.f.samples.push(stepsSample("U1", T0 - 10 * MINUTE));
    await p.companion.syncInBackground(failing);
    assert.ok((await p.files.list("")).length >= 2);

    p.events.emit({ type: "unpair" });
    await p.companion.wipesSettled();
    assert.deepEqual(await p.files.list(""), [], "nothing left on disk");
    assert.equal(p.f.storage.values.has(OUTBOX_KEY_NAME), false, "the outbox key is gone");
    assert.equal(p.f.storage.values.size, 0);

    // A restart starts from scratch with a new key.
    p.f.healthKit!.queried.length = 0;
    const after = await p.restart();
    assert.equal((await after.outbox!.pending()).length, 0);
    await after.syncInBackground(failing);
    assert.ok(p.f.healthKit!.queried.every((q) => q.since === 0));
  });

  it("ciphertext left behind by a deleted key is cleared at start, never opened", async () => {
    const p = await persistent();
    p.f.shares.push(shareAt(MARKER, T0));
    await p.companion.syncInBackground(failing);
    // The key is gone (a failed unpair step, a restore) but its records are not.
    p.f.storage.values.delete(OUTBOX_KEY_NAME);
    const after = await p.restart();
    assert.equal((await after.outbox!.pending()).length, 0);
    const { sent, send } = collecting();
    await after.syncInBackground(send);
    assert.equal(sent.length, 0);
  });

  for (const [name, damage] of [
    ["tampered", async (files: InMemoryKeyValueFileStorage) => {
      const bytes = (await files.get(HEALTH_STATE_NAME))!;
      bytes[bytes.length - 3]! ^= 0x10;
      await files.set(HEALTH_STATE_NAME, bytes);
    }],
    ["deleted", async (files: InMemoryKeyValueFileStorage) => files.delete(HEALTH_STATE_NAME)],
  ] as const) {
    it(`${name} health state fails closed: the app opens and nothing dated before the restart is re-sent`, async () => {
      const clock = new Clock();
      const p = await persistent(clock);
      p.f.samples.push(stepsSample("OLD", T0 - 5 * MINUTE));
      await p.companion.syncInBackground(collecting().send);
      await damage(p.files);

      clock.t += 10 * MINUTE;
      const after = await p.restart();
      assert.ok(after.outbox, "the outbox still works");
      p.f.samples.push(stepsSample("NEW", clock.t + MINUTE));
      clock.t += 2 * MINUTE;
      const { sent, send } = collecting();
      await after.syncInBackground(send);
      const ids = sentIds(sent);
      assert.equal(ids.length, 1);
      assert.ok(ids[0]!.includes("NEW"));
    });
  }

  it("without secure storage there is no persistent outbox and no per-process fallback", async () => {
    const f = fakes(new Clock());
    f.storage.isAvailable = async () => ({ available: false });
    const files = new InMemoryKeyValueFileStorage();
    const { companion } = await start(f, { persistentStorage: files });
    assert.ok(f.log.includes("startWebApp"));
    assert.equal(companion.outbox, null);
    f.shares.push(shareAt(MARKER, T0));
    assert.equal((await companion.syncInBackground(failing)).queued, 0);
    assert.deepEqual(await files.list(""), []);
  });

  it("unpair erases the disk and the key even when the key could not be loaded at start", async () => {
    const p = await persistent();
    p.f.shares.push(shareAt(MARKER, T0));
    p.f.samples.push(stepsSample("K1", T0 - 10 * MINUTE));
    await p.companion.syncInBackground(failing);
    // Next start: the Keychain read fails (e.g. before first unlock), so there is no outbox.
    const get = p.f.storage.get;
    p.f.storage.get = async () => {
      throw new Error("errSecInteractionNotAllowed");
    };
    const after = await p.restart();
    assert.equal(after.outbox, null);
    assert.ok((await p.files.list("")).length >= 2, "nothing was touched while the key was unreadable");
    p.f.storage.get = get;

    await after.unpair();
    assert.deepEqual(await p.files.list(""), []);
    assert.equal(p.f.storage.values.has(OUTBOX_KEY_NAME), false);
  });

  it("reports an unpair whose key deletion failed", async () => {
    const p = await persistent();
    const remove = p.f.storage.remove;
    p.f.storage.remove = async (options: { key: string }) => {
      if (options.key === OUTBOX_KEY_NAME) throw new Error("keystore down");
      return remove(options);
    };
    await assert.rejects(p.companion.unpair(), { code: "wipe_failed" });
    assert.deepEqual(await p.files.list(""), [], "the records are still deleted");
  });
});

describe("startMobileCompanion: Health Connect (Issue #75)", () => {
  const DAY = 24 * 60 * MINUTE;
  /** T0 is 2026-12-01 12:00 UTC; days are UTC here so the test does not depend on the machine. */
  const DAY_START = Date.parse("2026-12-01T00:00:00Z");
  const ALL = [
    "StepsRecord",
    "SleepSessionRecord",
    "RestingHeartRateRecord",
    "ExerciseSessionRecord",
    "WeightRecord",
    "NutritionRecord",
  ];

  function android(clock: Clock) {
    const f = fakes(clock);
    f.healthKit = null;
    f.healthConnect = healthConnectFake();
    return f;
  }

  const items = (sent: OutboxDelivery[]) =>
    sent
      .flatMap((d) => (d.payload.kind === "companion_ingest" ? d.payload.batch.items : []))
      .filter((i): i is HealthMetricItem => i.kind === "health_metric");

  it("reads every granted type, weight and nutrition day totals included, and catches up 30 days at most", async () => {
    const clock = new Clock();
    const f = android(clock);
    const hc = f.healthConnect!;
    hc.granted = [...ALL];
    hc.records.push(
      { recordType: "WeightRecord", metadata: { id: "w1" }, time: T0 - 60 * MINUTE, weightKg: 71.2 },
      { recordType: "WeightRecord", metadata: { id: "too-old" }, time: T0 - 40 * DAY, weightKg: 75 },
      { recordType: "StepsRecord", metadata: { id: "s1" }, startTime: T0 - 90 * MINUTE, endTime: T0 - 80 * MINUTE, count: 800 },
      {
        recordType: "NutritionRecord",
        metadata: { id: "b1", lastModifiedTime: T0 - 3 * 60 * MINUTE },
        startTime: DAY_START + 8 * 60 * MINUTE,
        endTime: DAY_START + 8 * 60 * MINUTE,
        mealType: 1,
        energyKcal: 450,
        proteinG: 30,
        carbsG: 40,
        fatG: 15,
      },
    );
    const { companion } = await start(f, { localDays: utcDays });
    const { sent, send } = collecting();
    const result = await companion.syncInBackground(send);
    assert.deepEqual(result.errors, {});
    assert.deepEqual(
      hc.reads.map((r) => r.recordTypes),
      ALL.map((t) => [t]),
      "one read per type, nutrition last",
    );
    for (const read of hc.reads.slice(0, -1)) {
      assert.equal(Date.parse(read.sinceIso), T0 - 30 * DAY, `${read.recordTypes} catches up 30 days`);
    }
    assert.equal(Date.parse(hc.reads.at(-1)!.sinceIso), DAY_START - 30 * DAY, "nutrition reads whole days");
    const got = Object.fromEntries(items(sent).map((i) => [i.metric_type, i.value]));
    assert.equal(got.weight, 71.2);
    assert.equal(got.steps, 800);
    assert.equal(got.calories_eaten, 450);
    assert.equal(got.protein_eaten, 30);
    assert.equal(got.breakfast, 450);
    assert.ok(!items(sent).some((i) => i.external_id.includes("too-old")));
    assert.deepEqual(f.biometricCalls, { isAvailable: 0, verify: 0 }, "background sync never asks the gate");

    // Breakfast edited in place in the diary app: same id, new value. The new total goes out.
    hc.records[3] = { ...hc.records[3]!, energyKcal: 700, metadata: { id: "b1", lastModifiedTime: T0 + 5 * MINUTE } };
    clock.t += 10 * MINUTE;
    hc.reads.length = 0;
    const again = collecting();
    await companion.syncInBackground(again.send);
    const second = items(again.sent);
    const firstIds = new Set(items(sent).map((i) => i.external_id));
    assert.deepEqual(
      second
        .filter((i) => !firstIds.has(i.external_id))
        .map((i) => [i.metric_type, i.value])
        .sort(),
      [
        ["breakfast", 700],
        ["calories_eaten", 700],
      ],
      "only the changed day figures are new rows; re-read weight and steps keep their ids (daemon duplicates)",
    );
    const weightRead = hc.reads.find((r) => r.recordTypes[0] === "WeightRecord")!;
    assert.equal(Date.parse(weightRead.sinceIso), T0 - 2 * 60 * MINUTE, "weight is read from its watermark minus the overlap");
  });

  it("types without permission are skipped, not an error; status reports what is granted", async () => {
    const f = android(new Clock());
    const hc = f.healthConnect!;
    hc.granted = ["NutritionRecord"];
    hc.grantOnRequest = [...ALL];
    const { companion } = await start(f, { localDays: utcDays });
    const result = await companion.syncInBackground(failing);
    assert.deepEqual(result.errors, {});
    const control = companion.healthConnect!;
    const before = await control.status();
    assert.deepEqual(before.granted, ["NutritionRecord"]);
    assert.equal(before.connected, false);
    assert.ok(before.lastSyncAt !== null);
    const after = await control.connect();
    assert.equal(hc.requests, 1);
    assert.deepEqual(after.granted, ALL);
    assert.equal(after.connected, true);
    assert.deepEqual(f.biometricCalls, { isAvailable: 0, verify: 0 });
  });

  it("connect does not open the permission sheet when Health Connect is missing", async () => {
    const f = android(new Clock());
    const hc = f.healthConnect!;
    hc.isAvailable = async () => ({ available: false, needsUpdate: true }) as { available: boolean };
    const { companion } = await start(f);
    const status = await companion.healthConnect!.connect();
    assert.equal(status.available, false);
    assert.equal(status.needsUpdate, true);
    assert.equal(hc.requests, 0);
    const result = await companion.syncInBackground(failing);
    assert.equal(result.queued, 0);
    assert.equal(hc.reads.length, 0);
  });

  it("never re-sends nutrition dated inside a forgotten window", async () => {
    const clock = new Clock();
    const f = android(clock);
    const hc = f.healthConnect!;
    hc.granted = [...ALL];
    const lunch = {
      recordType: "NutritionRecord",
      metadata: { id: "l1", lastModifiedTime: T0 - 5 * MINUTE },
      startTime: T0 - 6 * MINUTE,
      endTime: T0 - 5 * MINUTE,
      mealType: 2,
      energyKcal: 600,
    };
    hc.records.push(lunch);
    const { companion, events } = await start(f, { localDays: utcDays });
    await companion.syncInBackground(collecting().send);
    events.emit({ type: "forget_recent", windowMs: 15 * MINUTE });
    await companion.wipesSettled();
    clock.t += 30 * MINUTE;
    // Lunch edited after the forget: the record still ends inside the forgotten window.
    hc.records[0] = { ...lunch, energyKcal: 900, metadata: { id: "l1", lastModifiedTime: T0 + 20 * MINUTE } };
    const again = collecting();
    await companion.syncInBackground(again.send);
    assert.deepEqual(items(again.sent), [], "nothing from the forgotten window goes out again");
  });

  it("unpair forgets the nutrition figures sent, so a new pairing sends every day again", async () => {
    const f = android(new Clock());
    const hc = f.healthConnect!;
    hc.granted = [...ALL];
    hc.records.push({
      recordType: "NutritionRecord",
      metadata: { id: "d1" },
      startTime: DAY_START + 9 * 60 * MINUTE,
      endTime: DAY_START + 9 * 60 * MINUTE,
      mealType: 3,
      energyKcal: 500,
    });
    const { companion } = await start(f, { localDays: utcDays });
    const first = collecting();
    await companion.syncInBackground(first.send);
    assert.ok(items(first.sent).some((i) => i.metric_type === "calories_eaten"));
    await companion.unpair();
    assert.equal((await companion.healthConnect!.status()).lastSyncAt, null);
  });
});

describe("startMobileCompanion: Health Connect background sync (Issue #89)", () => {
  const DAY = 24 * 60 * MINUTE;
  const ALL = [
    "StepsRecord",
    "SleepSessionRecord",
    "RestingHeartRateRecord",
    "ExerciseSessionRecord",
    "WeightRecord",
    "NutritionRecord",
  ];

  /** Adds the optional background methods to the Health Connect fake. */
  function withBackground(hc: HealthConnectFake) {
    const bg = {
      supported: true,
      permitted: false,
      enabled: false,
      /** The user allows background reads in Health Connect's sheet. */
      permitOnEnable: true,
      staged: [] as unknown[],
      calls: [] as string[],
    };
    const state = () => ({ supported: bg.supported, permitted: bg.permitted, enabled: bg.enabled });
    Object.assign(hc, {
      backgroundSyncStatus: async () => {
        bg.calls.push("status");
        return state();
      },
      enableBackgroundSync: async () => {
        bg.calls.push("enable");
        if (bg.permitOnEnable) bg.permitted = true;
        if (bg.permitted) bg.enabled = true;
        return state();
      },
      disableBackgroundSync: async () => {
        bg.calls.push("disable");
        bg.enabled = false;
        bg.staged.length = 0;
      },
      consumeBackgroundRecords: async () => {
        bg.calls.push("consume");
        return { records: bg.staged.splice(0) };
      },
      clearBackgroundRecords: async () => {
        bg.calls.push("clear");
        bg.staged.length = 0;
      },
    });
    return bg;
  }

  function android(clock: Clock) {
    const f = fakes(clock);
    f.healthKit = null;
    f.healthConnect = healthConnectFake();
    f.healthConnect.granted = [...ALL];
    return f;
  }

  const weights = (sent: OutboxDelivery[]) =>
    sent
      .flatMap((d) => (d.payload.kind === "companion_ingest" ? d.payload.batch.items : []))
      .filter((i): i is HealthMetricItem => i.kind === "health_metric" && i.metric_type === "weight")
      .map((i) => i.external_id);

  const weight = (id: string, time: number, weightKg = 70) => ({ recordType: "WeightRecord", metadata: { id }, time, weightKg });

  it("an older shim has no background status and syncs exactly as before", async () => {
    const f = android(new Clock());
    f.healthConnect!.records.push(weight("w1", T0 - 60 * MINUTE));
    const { companion } = await start(f);
    const status = await companion.healthConnect!.status();
    assert.equal(status.background, null);
    assert.deepEqual(await companion.healthConnect!.setBackgroundSync(true), status, "a no-op that reports the status");
    const { sent, send } = collecting();
    assert.deepEqual((await companion.syncInBackground(send)).errors, {});
    assert.equal(weights(sent).length, 1);
  });

  it("reports, turns on (asking for background reads) and turns off the 4-hourly check", async () => {
    const f = android(new Clock());
    const bg = withBackground(f.healthConnect!);
    const { companion } = await start(f);
    const control = companion.healthConnect!;
    assert.deepEqual((await control.status()).background, { supported: true, permitted: false, enabled: false });
    assert.deepEqual((await control.setBackgroundSync(true)).background, { supported: true, permitted: true, enabled: true });
    assert.deepEqual((await control.setBackgroundSync(false)).background, { supported: true, permitted: true, enabled: false });
    assert.deepEqual(
      bg.calls.filter((c) => c !== "status"),
      ["enable", "disable"],
    );
    assert.deepEqual(f.biometricCalls, { isAvailable: 0, verify: 0 }, "never through the gate");
  });

  it("declined background access leaves it off; unsupported or nothing shared never asks", async () => {
    const f = android(new Clock());
    const bg = withBackground(f.healthConnect!);
    bg.permitOnEnable = false;
    const { companion } = await start(f);
    const control = companion.healthConnect!;
    assert.deepEqual((await control.setBackgroundSync(true)).background, { supported: true, permitted: false, enabled: false });
    assert.deepEqual(bg.calls.filter((c) => c === "enable"), ["enable"]);

    f.healthConnect!.granted = [];
    await control.setBackgroundSync(true);
    bg.supported = false;
    f.healthConnect!.granted = [...ALL];
    const status = await control.setBackgroundSync(true);
    assert.deepEqual(status.background, { supported: false, permitted: false, enabled: false });
    assert.deepEqual(bg.calls.filter((c) => c === "enable"), ["enable"], "asked once only");
  });

  it("sends staged records the catch-up window no longer reaches, never staged ones inside it", async () => {
    const clock = new Clock();
    const f = android(clock);
    const hc = f.healthConnect!;
    const bg = withBackground(hc);
    hc.records.push(weight("w1", T0 - 60 * MINUTE));
    const { companion } = await start(f);
    await companion.syncInBackground(collecting().send);

    // 40 days without opening the app: the foreground read now starts at T0 + 10 days.
    clock.t = T0 + 40 * DAY;
    const gap = weight("w-gap", T0 + 2 * DAY, 71);
    const fresh = weight("w-new", T0 + 39 * DAY, 72);
    hc.records.push(gap, fresh);
    bg.staged.push(
      gap,
      fresh,
      // Inside the read window but not returned by the read (as when a capped read stops early):
      // it must neither go out nor move the watermark past what the read has not returned.
      weight("w-inside", T0 + 39 * DAY + 12 * 60 * MINUTE, 73),
      { recordType: "NutritionRecord", metadata: { id: "meal" }, startTime: T0 + DAY, endTime: T0 + DAY, energyKcal: 500 },
      { recordType: "Bogus", metadata: { id: "x" }, time: T0 + DAY },
      null,
    );
    const { sent, send } = collecting();
    assert.deepEqual((await companion.syncInBackground(send)).errors, {});
    const ids = weights(sent);
    assert.ok(ids.some((id) => id.includes("w-gap")), "the gap record goes out");
    assert.equal(ids.filter((id) => id.includes("w-new")).length, 1, "read fresh, not twice");
    assert.ok(!ids.some((id) => id.includes("w-inside")), "a staged record inside the read window is left to the read");
    assert.equal(bg.staged.length, 0, "taken");

    clock.t += 10 * MINUTE;
    hc.reads.length = 0;
    await companion.syncInBackground(collecting().send);
    const weightRead = hc.reads.find((r) => r.recordTypes[0] === "WeightRecord")!;
    assert.equal(Date.parse(weightRead.sinceIso), T0 + 39 * DAY - 60 * MINUTE, "the watermark is the read's, not a staged record's");
  });

  it("a failing take does not stop the foreground read", async () => {
    const f = android(new Clock());
    const hc = f.healthConnect!;
    withBackground(hc);
    (hc as unknown as { consumeBackgroundRecords: () => Promise<never> }).consumeBackgroundRecords = async () => {
      throw new Error("unavailable");
    };
    hc.records.push(weight("w1", T0 - 60 * MINUTE));
    const { companion } = await start(f);
    const { sent, send } = collecting();
    assert.deepEqual((await companion.syncInBackground(send)).errors, {});
    assert.equal(weights(sent).length, 1);
  });

  it("a failing foreground read keeps the staged records for the next sync (taken only after every read)", async () => {
    const clock = new Clock();
    const f = android(clock);
    const hc = f.healthConnect!;
    const bg = withBackground(hc);
    hc.records.push(weight("w1", T0 - 60 * MINUTE));
    const { companion } = await start(f);
    await companion.syncInBackground(collecting().send);

    bg.calls.length = 0;
    clock.t = T0 + 40 * DAY;
    const gap = weight("w-gap", T0 + 2 * DAY, 71);
    bg.staged.push(gap);
    const readDelta = hc.readDelta;
    let readFails = true;
    hc.readDelta = async (options) => {
      // A transient IPC error on the last per-record type, after the others were read.
      if (readFails && options.recordTypes[0] === "WeightRecord") throw new Error("unavailable");
      return readDelta(options);
    };
    const first = await companion.syncInBackground(collecting().send);
    assert.ok(Object.keys(first.errors).length > 0, "the read error is reported");
    assert.ok(!bg.calls.includes("consume"), "nothing taken before every read succeeded");
    assert.equal(bg.staged.length, 1, "the staged gap record is still there");

    readFails = false;
    clock.t += 10 * MINUTE;
    const { sent, send } = collecting();
    assert.deepEqual((await companion.syncInBackground(send)).errors, {});
    assert.ok(weights(sent).some((id) => id.includes("w-gap")), "and goes out on the next good sync");
    assert.equal(bg.staged.length, 0);
  });

  it("with nothing shared, sync reads nothing, takes nothing and does not claim a sync", async () => {
    const clock = new Clock();
    const f = android(clock);
    const hc = f.healthConnect!;
    const bg = withBackground(hc);
    hc.granted = [];
    hc.grantOnRequest = [...ALL];
    bg.staged.push(weight("w1", T0 - 60 * MINUTE));
    const { companion } = await start(f);
    assert.deepEqual((await companion.syncInBackground(failing)).errors, {});
    assert.equal(hc.reads.length, 0, "no readDelta while disconnected");
    assert.ok(!bg.calls.includes("consume"));
    assert.equal(bg.staged.length, 1);
    const control = companion.healthConnect!;
    assert.equal((await control.status()).lastSyncAt, null, "never synced");
    // First connect: still no "last synced" until a sync really read something.
    assert.equal((await control.connect()).lastSyncAt, null);
    clock.t += MINUTE;
    await companion.syncInBackground(collecting().send);
    assert.equal((await control.status()).lastSyncAt, clock.t);
    assert.equal(hc.reads.length, ALL.length);
  });

  it("forget-recent deletes staged records; unpair turns background reads off and deletes them", async () => {
    const f = android(new Clock());
    const bg = withBackground(f.healthConnect!);
    const { companion, events } = await start(f);
    await companion.healthConnect!.setBackgroundSync(true);
    bg.staged.push(weight("w1", T0 - 60 * MINUTE));
    events.emit({ type: "forget_recent", windowMs: 15 * MINUTE });
    await companion.wipesSettled();
    assert.ok(bg.calls.includes("clear"));
    assert.equal(bg.staged.length, 0);
    bg.staged.push(weight("w2", T0 - 30 * MINUTE));
    await companion.unpair();
    assert.equal(bg.enabled, false);
    assert.equal(bg.staged.length, 0);
    assert.ok(bg.calls.includes("disable"));
  });
});
