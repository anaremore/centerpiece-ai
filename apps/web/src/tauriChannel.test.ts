import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  type TauriChannelFrame,
  type TauriChannelInternals,
  type TauriStreamPacket,
  openTauriChannel,
  streamTauriChat,
} from "./tauriChannel.ts";

interface FakeEvent {
  type: string;
  text: string;
}

describe("streamTauriChat (Tauri 2.13 channel wire protocol)", () => {
  it("unwraps { message, index } frames in order even when large payloads arrive out of order and before/after { end: true, index }", async () => {
    const callbacks = new Map<number, (frame: TauriChannelFrame<TauriStreamPacket<FakeEvent>>) => void>();
    const unregistered: number[] = [];
    let nextCbId = 42;

    const internals: TauriChannelInternals = {
      transformCallback(cb) {
        const id = nextCbId++;
        if (cb) {
          callbacks.set(id, cb as (frame: TauriChannelFrame<TauriStreamPacket<FakeEvent>>) => void);
        }
        return id;
      },
      unregisterCallback(id) {
        unregistered.push(id);
        callbacks.delete(id);
      },
      async invoke<T = unknown>(cmd: string, args?: Record<string, unknown>): Promise<T> {
        assert.equal(cmd, "api_chat_stream");
        const onEvent = args?.onEvent as string;
        assert.ok(onEvent.startsWith("__CHANNEL__:"));
        const cbId = Number(onEvent.slice("__CHANNEL__:".length));
        const send = callbacks.get(cbId);
        assert.ok(send);

        // Simulate Tauri 2.13 out-of-order delivery:
        // index 1 arrives first, then index 0 (e.g. >8 KiB fetch), then { end: true, index: 3 },
        // and finally index 2 arrives last.
        queueMicrotask(() => {
          send({ index: 1, message: { kind: "event", event: { type: "delta", text: "world" } } });
          send({ index: 0, message: { kind: "event", event: { type: "delta", text: "hello " } } });
          send({ end: true, index: 3 });
          queueMicrotask(() => {
            send({ index: 2, message: { kind: "event", event: { type: "done", text: "!" } } });
          });
        });
        return undefined as T;
      },
    };

    const controller = new AbortController();
    const received: FakeEvent[] = [];
    for await (const ev of streamTauriChat<Record<string, unknown>, FakeEvent>(
      internals,
      { message: "hi" },
      controller.signal,
      (code, msg) => new Error(`${code}: ${msg}`),
    )) {
      received.push(ev);
    }

    assert.deepEqual(received, [
      { type: "delta", text: "hello " },
      { type: "delta", text: "world" },
      { type: "done", text: "!" },
    ]);
    assert.deepEqual(unregistered, [42]);
  });

  it("propagates error packets wrapped in { message, index }", async () => {
    let cb: ((frame: TauriChannelFrame<TauriStreamPacket<FakeEvent>>) => void) | undefined;
    const internals: TauriChannelInternals = {
      transformCallback(fn) {
        cb = fn as typeof cb;
        return 7;
      },
      async invoke<T = unknown>(): Promise<T> {
        queueMicrotask(() => {
          cb?.({ index: 0, message: { kind: "error", code: "rate_limited", message: "slow down" } });
          cb?.({ end: true, index: 1 });
        });
        return undefined as T;
      },
    };

    const controller = new AbortController();
    await assert.rejects(async () => {
      for await (const _ of streamTauriChat<Record<string, unknown>, FakeEvent>(
        internals,
        {},
        controller.signal,
        (code, msg) => new Error(`${code}: ${msg}`),
      )) {
        // should throw
      }
    }, /rate_limited: slow down/);
  });
});

describe("openTauriChannel (PTT voice levels)", () => {
  it("delivers messages in index order, then unregisters on end", () => {
    let cb: ((frame: TauriChannelFrame<number>) => void) | undefined;
    const unregistered: number[] = [];
    const internals: TauriChannelInternals = {
      transformCallback(fn) {
        cb = fn as typeof cb;
        return 5;
      },
      unregisterCallback(id) {
        unregistered.push(id);
      },
      async invoke<T = unknown>(): Promise<T> {
        return undefined as T;
      },
    };
    const seen: number[] = [];
    const channel = openTauriChannel<number>(internals, (level) => seen.push(level));
    assert.equal(channel.arg, "__CHANNEL__:5");
    cb?.({ index: 1, message: 0.4 });
    cb?.({ index: 0, message: 0.2 });
    cb?.({ end: true, index: 2 });
    assert.deepEqual(seen, [0.2, 0.4]);
    assert.deepEqual(unregistered, [5]);
    channel.close();
    assert.deepEqual(unregistered, [5], "close is idempotent");
  });

  it("delivers nothing after close()", () => {
    let cb: ((frame: TauriChannelFrame<number>) => void) | undefined;
    const internals: TauriChannelInternals = {
      transformCallback(fn) {
        cb = fn as typeof cb;
        return 9;
      },
      async invoke<T = unknown>(): Promise<T> {
        return undefined as T;
      },
    };
    const seen: number[] = [];
    const channel = openTauriChannel<number>(internals, (level) => seen.push(level));
    cb?.({ index: 0, message: 1 });
    channel.close();
    cb?.({ index: 1, message: 2 });
    assert.deepEqual(seen, [1]);
  });
});
