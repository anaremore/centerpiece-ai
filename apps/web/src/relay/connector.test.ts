import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { PairingError, type SocketFactory, pairWithPin, pairWithQr, reconnector, runHandshake } from "./connector.ts";
import type { E2eeModule, Handshake, PairedDevice } from "./e2ee.ts";
import { FakeSession, FakeSocket } from "./fakes.ts";
import { RelayUrlError } from "./relayUrl.ts";
import { RelayError } from "./transport.ts";

const ROOM_A = "A".repeat(43);
const ROOM_B = "B".repeat(43);
const NOW = () => 1_800_000_000;

/** A handshake that expects `[2]` then `[4]` from the daemon, like the real one expects its messages. */
class FakeHandshake implements Handshake {
  readonly hello = new Uint8Array([1]);
  freed = false;
  failRespondWith: string | null = null;
  device: PairedDevice | undefined;

  constructor(device?: PairedDevice) {
    this.device = device;
  }

  respond(message: Uint8Array): Uint8Array {
    if (this.failRespondWith) throw new Error(this.failRespondWith);
    if (message[0] !== 2) throw new Error("malformed");
    return new Uint8Array([3]);
  }

  finish(message: Uint8Array): FakeSession {
    if (message[0] !== 4) throw new Error("authentication_failed");
    return FakeSession.pair()[0];
  }

  takePaired() {
    const device = this.device;
    this.device = undefined;
    return device;
  }

  free() {
    this.freed = true;
  }
}

/** Answers the device's messages the way a daemon would; `extra` frames follow the accept. */
function daemonSocket(options: { answer?: boolean; extra?: Uint8Array[] } = {}) {
  const socket = new FakeSocket();
  socket.onSend = (frame) => {
    if (options.answer === false) return;
    if (frame[0] === 1) queueMicrotask(() => socket.deliver(new Uint8Array([2])));
    if (frame[0] === 3) {
      queueMicrotask(() => {
        socket.deliver(new Uint8Array([4]));
        for (const extra of options.extra ?? []) socket.deliver(extra);
      });
    }
  };
  return socket;
}

/** Opens sockets only in `open` rooms and records every URL dialled. */
function sockets(open: Record<string, FakeSocket>) {
  const dialled: string[] = [];
  const factory: SocketFactory = async (url) => {
    dialled.push(url);
    const room = url.split("/v1/room/")[1]!.split("/")[0]!;
    const socket = open[room];
    if (!socket) throw new RelayError("unreachable");
    return socket;
  };
  return { factory, dialled };
}

function fakeDevice(handshake: FakeHandshake): PairedDevice & { reconnects: string[] } {
  const reconnects: string[] = [];
  return {
    deviceId: "dev",
    daemonPk: "pk",
    reconnects,
    exportRecord: () => new Uint8Array(97),
    rooms: () => [ROOM_A, ROOM_B],
    reconnect(room) {
      reconnects.push(room);
      return handshake;
    },
    free() {},
  };
}

describe("reconnect", () => {
  it("tries this hour's room, then the previous hour's, and completes the handshake", async () => {
    const handshake = new FakeHandshake();
    const device = fakeDevice(handshake);
    const socket = daemonSocket();
    const { factory, dialled } = sockets({ [ROOM_B]: socket });
    const connect = reconnector({ relayUrl: "wss://relay.example/", device, sockets: factory, now: NOW });
    const connection = await connect(new AbortController().signal);
    assert.deepEqual(dialled, [
      `wss://relay.example/v1/room/${ROOM_A}/client`,
      `wss://relay.example/v1/room/${ROOM_B}/client`,
    ]);
    assert.deepEqual(device.reconnects, [ROOM_B]);
    assert.deepEqual(socket.sent, [new Uint8Array([1]), new Uint8Array([3])]);
    assert.ok(connection.session);
    assert.ok(handshake.freed, "handshake state is wiped");
  });

  it("refuses a plaintext relay to another host before dialling anything", () => {
    const { factory, dialled } = sockets({});
    assert.throws(
      () => reconnector({ relayUrl: "ws://relay.example", device: fakeDevice(new FakeHandshake()), sockets: factory }),
      RelayUrlError,
    );
    assert.deepEqual(dialled, []);
  });

  it("allows plaintext only to loopback", async () => {
    const { factory, dialled } = sockets({ [ROOM_A]: daemonSocket() });
    const connect = reconnector({
      relayUrl: "ws://127.0.0.1:9000",
      device: fakeDevice(new FakeHandshake()),
      sockets: factory,
      now: NOW,
    });
    await connect(new AbortController().signal);
    assert.deepEqual(dialled, [`ws://127.0.0.1:9000/v1/room/${ROOM_A}/client`]);
  });

  it("reports unreachable when no room is open", async () => {
    const { factory } = sockets({});
    const connect = reconnector({ relayUrl: "wss://relay.example", device: fakeDevice(new FakeHandshake()), sockets: factory, now: NOW });
    await assert.rejects(connect(new AbortController().signal), (e: unknown) => e instanceof RelayError && e.code === "unreachable");
  });

  it("reports a rejection when the daemon fails authentication, and closes the socket", async () => {
    const handshake = new FakeHandshake();
    handshake.failRespondWith = "authentication_failed";
    const socket = daemonSocket();
    const { factory } = sockets({ [ROOM_A]: socket });
    const connect = reconnector({ relayUrl: "wss://relay.example", device: fakeDevice(handshake), sockets: factory, now: NOW });
    await assert.rejects(connect(new AbortController().signal), (e: unknown) => e instanceof RelayError && e.code === "rejected");
    assert.ok(socket.closed);
    assert.ok(handshake.freed);
  });
});

describe("runHandshake", () => {
  it("treats a socket that ends before the accept as unreachable, not as a rejection", async () => {
    const socket = new FakeSocket();
    socket.onSend = (frame) => {
      if (frame[0] === 1) queueMicrotask(() => socket.deliver(new Uint8Array([2])));
      if (frame[0] === 3) queueMicrotask(() => socket.drop());
    };
    await assert.rejects(runHandshake(socket, new FakeHandshake(), NOW), (e: unknown) => e instanceof RelayError && e.code === "unreachable");
  });

  it("gives up when the daemon does not answer in time", async () => {
    const socket = daemonSocket({ answer: false });
    await assert.rejects(runHandshake(socket, new FakeHandshake(), NOW, { timeoutMs: 20 }), (e: unknown) => e instanceof RelayError && e.code === "unreachable");
    assert.ok(socket.closed);
  });

  it("stops at once when its signal aborts, without waiting for the deadline", async () => {
    const socket = daemonSocket({ answer: false });
    const abort = new AbortController();
    const started = Date.now();
    const result = runHandshake(socket, new FakeHandshake(), NOW, { signal: abort.signal });
    await new Promise((resolve) => setImmediate(resolve));
    abort.abort();
    await assert.rejects(result, (e: unknown) => e instanceof RelayError && e.code === "unreachable");
    assert.ok(socket.closed);
    assert.ok(Date.now() - started < 1_000, "not the 10 s handshake timeout");
    // Already aborted: nothing is sent at all.
    const idle = daemonSocket();
    await assert.rejects(runHandshake(idle, new FakeHandshake(), NOW, { signal: abort.signal }), RelayError);
    assert.deepEqual(idle.sent, []);
    assert.ok(idle.closed);
  });

  it("refuses a non-binary message during the handshake", async () => {
    const socket = new FakeSocket();
    socket.onSend = () => queueMicrotask(() => socket.deliverText());
    await assert.rejects(runHandshake(socket, new FakeHandshake(), NOW), RelayError);
    assert.ok(socket.closed);
  });

  it("refuses data that arrives together with the accept", async () => {
    const socket = daemonSocket({ extra: [new Uint8Array([9])] });
    await assert.rejects(runHandshake(socket, new FakeHandshake(), NOW), (e: unknown) => e instanceof RelayError && e.code === "protocol");
    assert.ok(socket.closed);
  });

  it("holds frames that arrive after the handshake for the transport", async () => {
    const socket = daemonSocket();
    await runHandshake(socket, new FakeHandshake(), NOW);
    socket.deliver(new Uint8Array([7]));
    const received: Uint8Array[] = [];
    socket.listen({ message: (frame) => received.push(frame), invalid() {}, closed() {} });
    assert.deepEqual(received, [new Uint8Array([7])]);
  });
});

describe("pairing", () => {
  function module(handshake: FakeHandshake, spent: string[]): E2eeModule {
    return {
      parseQr: () => ({
        relayUrl: "wss://relay.example",
        room: ROOM_A,
        start: () => handshake,
        free() {},
      }),
      parsePin: () => ({
        rooms: () => [ROOM_A, ROOM_B],
        start(room) {
          spent.push(room);
          return handshake;
        },
        free() {},
      }),
      importDevice: () => {
        throw new Error("unused");
      },
    };
  }

  it("does not spend the PIN when no room opens", async () => {
    const spent: string[] = [];
    const { factory } = sockets({});
    await assert.rejects(
      pairWithPin(module(new FakeHandshake(), spent), "wss://relay.example", "4821-739204", factory, NOW),
      (e: unknown) => e instanceof PairingError && e.code === "unreachable",
    );
    assert.deepEqual(spent, []);
  });

  it("spends the PIN in the room that opened and returns the paired device", async () => {
    const spent: string[] = [];
    const device = fakeDevice(new FakeHandshake());
    const { factory } = sockets({ [ROOM_B]: daemonSocket() });
    const paired = await pairWithPin(module(new FakeHandshake(device), spent), "wss://relay.example/", "4821-739204", factory, NOW);
    assert.deepEqual(spent, [ROOM_B]);
    assert.equal(paired.device, device);
    assert.equal(paired.relayUrl, "wss://relay.example");
  });

  it("refuses a PIN pairing through a plaintext relay to another host", async () => {
    const spent: string[] = [];
    const { factory, dialled } = sockets({ [ROOM_A]: daemonSocket() });
    await assert.rejects(
      pairWithPin(module(new FakeHandshake(), spent), "ws://relay.example", "4821-739204", factory, NOW),
      RelayUrlError,
    );
    assert.deepEqual(dialled, []);
    assert.deepEqual(spent, []);
  });

  it("pairs with a scanned QR link", async () => {
    const device = fakeDevice(new FakeHandshake());
    const socket = daemonSocket();
    const { factory, dialled } = sockets({ [ROOM_A]: socket });
    const paired = await pairWithQr(module(new FakeHandshake(device), []), "https://app.example/pair#x", factory, NOW);
    assert.equal(paired.device, device);
    assert.deepEqual(dialled, [`wss://relay.example/v1/room/${ROOM_A}/client`]);
  });

  it("fails if the daemon accepts without completing the pairing", async () => {
    const { factory } = sockets({ [ROOM_A]: daemonSocket() });
    await assert.rejects(
      pairWithQr(module(new FakeHandshake(undefined), []), "https://app.example/pair#x", factory, NOW),
      (e: unknown) => e instanceof PairingError && e.code === "protocol",
    );
  });
});

/** Models a wasm-bindgen object: `free()` throws once it was freed or consumed by a by-value call. */
class WasmObject {
  consumed = false;
  freed = false;
  free() {
    if (this.consumed || this.freed) throw new Error("null pointer passed to rust");
    this.freed = true;
  }
}

describe("pairing cleanup (review findings B1, S2, S3)", () => {
  function consumingModule(handshake: Handshake, objects: WasmObject[], startThrows = false): E2eeModule {
    return {
      parseQr: () => {
        const object = Object.assign(new WasmObject(), {
          relayUrl: "wss://relay.example",
          room: ROOM_A,
          start: () => {
            object.consumed = true;
            if (startThrows) throw new Error("pairing_expired");
            return handshake;
          },
        });
        objects.push(object);
        return object;
      },
      parsePin: () => {
        const object = Object.assign(new WasmObject(), {
          rooms: () => [ROOM_A],
          start: () => {
            object.consumed = true;
            if (startThrows) throw new Error("invalid_time");
            return handshake;
          },
        });
        objects.push(object);
        return object;
      },
      importDevice: () => {
        throw new Error("unused");
      },
    };
  }

  it("a QR pairing survives a free() that throws because start() consumed the object", async () => {
    const device = fakeDevice(new FakeHandshake());
    const socket = daemonSocket();
    const { factory } = sockets({ [ROOM_A]: socket });
    const objects: WasmObject[] = [];
    const paired = await pairWithQr(consumingModule(new FakeHandshake(device), objects), "https://app.example/pair#x", factory, NOW);
    assert.equal(paired.device, device);
    assert.equal(socket.closed, false, "the live session is handed over, not discarded");
    assert.equal(objects.length, 1);
  });

  it("a PIN pairing survives the same", async () => {
    const device = fakeDevice(new FakeHandshake());
    const socket = daemonSocket();
    const { factory } = sockets({ [ROOM_A]: socket });
    const paired = await pairWithPin(consumingModule(new FakeHandshake(device), []), "wss://relay.example", "4821-739204", factory, NOW);
    assert.equal(paired.device, device);
    assert.equal(socket.closed, false);
  });

  for (const mode of ["QR", "PIN"] as const) {
    it(`closes the socket and reports the real error when a ${mode} start fails (S2)`, async () => {
      const socket = daemonSocket();
      const { factory } = sockets({ [ROOM_A]: socket });
      const e2ee = consumingModule(new FakeHandshake(), [], true);
      const pairing =
        mode === "QR"
          ? pairWithQr(e2ee, "https://app.example/pair#x", factory, NOW)
          : pairWithPin(e2ee, "wss://relay.example", "4821-739204", factory, NOW);
      await assert.rejects(pairing, (error: unknown) => error instanceof Error && error.message !== "null pointer passed to rust");
      assert.ok(socket.closed, "socket not leaked");
    });
  }

  for (const [what, after] of [
    ["the socket closes", (socket: FakeSocket) => socket.drop()],
    ["a text message arrives", (socket: FakeSocket) => socket.deliverText()],
  ] as const) {
    it(`does not hand over a connection when ${what} right after the accept (S3)`, async () => {
      const socket = new FakeSocket();
      const sessions: FakeSession[] = [];
      const handshake = new FakeHandshake();
      const finish = handshake.finish.bind(handshake);
      handshake.finish = (message) => {
        const session = finish(message);
        sessions.push(session);
        return session;
      };
      socket.onSend = (frame) => {
        if (frame[0] === 1) queueMicrotask(() => socket.deliver(new Uint8Array([2])));
        if (frame[0] === 3) {
          queueMicrotask(() => {
            socket.deliver(new Uint8Array([4]));
            after(socket);
          });
        }
      };
      await assert.rejects(runHandshake(socket, handshake, NOW), RelayError);
      assert.ok(socket.closed);
      assert.ok(sessions[0]?.freed, "the session's keys are wiped");
    });
  }
});
