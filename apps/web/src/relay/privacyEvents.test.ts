import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { afterEach, describe, it } from "node:test";
import { startMobileCompanion } from "../../../mobile/src/bootstrap.ts";
import { createHardeningApi, type JsonCall } from "../apiHardening.ts";
import { IdbKeyValueFileStorage, type RecordBackend } from "../mobile/idbStorage.ts";
import { clearPairing, emitPrivacyEvent, type PrivacyEvent, privacyEvents } from "./privacyEvents.ts";
import { resetDeviceKeyStoreForTests } from "./runtime.ts";

function record() {
  const seen: PrivacyEvent[] = [];
  const stop = privacyEvents.subscribe((event) => seen.push(event));
  return { seen, stop };
}

const unused: JsonCall = async () => {
  throw new Error("unused");
};

describe("privacyEvents", () => {
  it("delivers to every subscriber until it unsubscribes", () => {
    const a = record();
    const b = record();
    emitPrivacyEvent({ type: "unpair" });
    a.stop();
    emitPrivacyEvent({ type: "forget_recent", windowMs: 1 });
    b.stop();
    assert.deepEqual(a.seen, [{ type: "unpair" }]);
    assert.deepEqual(b.seen, [{ type: "unpair" }, { type: "forget_recent", windowMs: 1 }]);
  });

  it("a throwing listener does not stop the others", () => {
    const stopBad = privacyEvents.subscribe(() => {
      throw new Error("bad");
    });
    const good = record();
    emitPrivacyEvent({ type: "unpair" });
    stopBad();
    good.stop();
    assert.deepEqual(good.seen, [{ type: "unpair" }]);
  });
});

describe("forgetRecent emits forget_recent", () => {
  it("with the window in ms, only after the daemon answered", async () => {
    const { seen, stop } = record();
    let answered = 0;
    const call: JsonCall = async <T>() => {
      // Nothing is emitted before the daemon has forgotten.
      assert.equal(seen.length, answered);
      answered++;
      return { window: "15m", since: "", deleted: {}, total: 0 } as T;
    };
    const api = createHardeningApi(call, unused);
    await api.forgetRecent("15m");
    await api.forgetRecent("1h");
    stop();
    assert.deepEqual(seen, [
      { type: "forget_recent", windowMs: 15 * 60 * 1000 },
      { type: "forget_recent", windowMs: 60 * 60 * 1000 },
    ]);
  });

  it("not when the daemon refuses, nor for a window it would not accept", async () => {
    const { seen, stop } = record();
    const failing: JsonCall = async () => {
      throw new Error("The daemon answered with status 500.");
    };
    await assert.rejects(createHardeningApi(failing, unused).forgetRecent("1h"));
    await assert.rejects(createHardeningApi(failing, unused).forgetRecent("24h" as never));
    stop();
    assert.deepEqual(seen, []);
  });
});

describe("clearPairing emits unpair", () => {
  it("after the clear", async () => {
    const order: string[] = [];
    const stop = privacyEvents.subscribe((event) => order.push(event.type));
    await clearPairing(async () => void order.push("clear"));
    stop();
    assert.deepEqual(order, ["clear", "unpair"]);
  });

  it("even when the clear fails, and still reports the failure", async () => {
    const { seen, stop } = record();
    await assert.rejects(
      clearPairing(async () => {
        throw new Error("keystore");
      }),
      /keystore/,
    );
    stop();
    assert.deepEqual(seen, [{ type: "unpair" }]);
  });

  it("remoteSession.forget() goes through it", () => {
    const source = readFileSync(new URL("./remoteSession.ts", import.meta.url), "utf8");
    const forget = /export async function forget\(\) \{([\s\S]*?)\n\}/.exec(source)?.[1] ?? "";
    assert.match(forget, /await clearPairing\(\(\) => keyStore\(\)\.clear\(\)\)/);
    assert.doesNotMatch(forget, /^\s*await keyStore\(\)\.clear\(\);/m);
  });
});

describe("the phone companion on these events", () => {
  afterEach(() => resetDeviceKeyStoreForTests());

  it("an unpair wipes the persisted outbox records and the Keychain outbox key", async () => {
    const records = new Map<string, unknown>();
    const backend: RecordBackend = {
      get: async (name) => records.get(name),
      put: async (name, value) => void records.set(name, value),
      delete: async (name) => void records.delete(name),
      keys: async () => [...records.keys()],
      clear: async () => records.clear(),
    };
    const secure = new Map<string, string>();
    const companion = await startMobileCompanion({
      bridge: {
        isNativePlatform: () => true,
        Plugins: {
          DeviceSecureStorage: {
            isAvailable: async () => ({ available: true }),
            get: async ({ key }: { key: string }) => ({ value: secure.get(key) ?? null }),
            set: async ({ key, value }: { key: string; value: string }) => void secure.set(key, value),
            remove: async ({ key }: { key: string }) => void secure.delete(key),
          },
        },
      },
      lifecycle: { subscribe: () => () => {} },
      register: () => {},
      brand: { display_name: "Example", bundle_id: "org.example.app" },
      privacyEvents,
      persistentStorage: new IdbKeyValueFileStorage(backend),
      startWebApp: () => {},
    });
    await companion.outbox!.enqueueIngestBatch(
      { items: [{ kind: "note", external_id: "n1", text: "plaintext marker", captured_at: new Date().toISOString() }] },
      Date.now(),
    );
    assert.ok([...records.keys()].some((name) => name.startsWith("outbox/")));
    // Ciphertext only: every record is bytes and none carries the note's text.
    for (const value of records.values()) {
      assert.ok(value instanceof Uint8Array);
      assert.ok(!Buffer.from(value).toString("latin1").includes("plaintext marker"));
    }
    assert.ok(secure.size > 0);

    await clearPairing(async () => {});
    await companion.wipesSettled();
    companion.dispose();
    assert.deepEqual([...records.keys()], []);
    assert.equal(secure.size, 0);
  });
});
