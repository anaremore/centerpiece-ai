import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  dualPathConnector,
  isLanHub,
  LAN_HEAD_START_MS,
  lanConnector,
  lanServiceType,
  lanTag,
  type LanEndpoint,
  type LanHub,
  type LanTransport,
  parseLanInfo,
  type Timers,
} from "./dualPathConnector.ts";
import type { Handshake, PairedDevice } from "./e2ee.ts";
import { FakeSession, FakeSocket } from "./fakes.ts";
import { type Connect, type Connection, RelayError } from "./transport.ts";

/** Shared with `crates/core-api/src/lan.rs` (`VECTOR_ROOM`, `VECTOR_TAG`). */
const VECTOR_ROOM = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc";
const VECTOR_TAG = "l_HidqI-03sk0JD8ZwgmqPi4eR4oC_meRT2YVCtlCu8";
const ROOM_A = "A".repeat(43);
const ROOM_B = "B".repeat(42) + "A";
const HUB: LanHub = { hubId: "h".repeat(42) + "A", service: "_acme-lan._tcp.local." };
const ENDPOINT: LanEndpoint = { host: "192.168.1.20", port: 47480 };
const NOW = () => 1_800_000_000;

class FakeHandshake implements Handshake {
  readonly hello = new Uint8Array([1]);
  freed = false;
  respond(message: Uint8Array): Uint8Array {
    if (message[0] !== 2) throw new Error("malformed");
    return new Uint8Array([3]);
  }
  finish(message: Uint8Array): FakeSession {
    if (message[0] !== 4) throw new Error("authentication_failed");
    return FakeSession.pair()[0];
  }
  takePaired() {
    return undefined;
  }
  free() {
    this.freed = true;
  }
}

/** A daemon on the LAN socket: answers hello and finish like the real one. */
function daemonSocket(accept = true) {
  const socket = new FakeSocket();
  socket.onSend = (frame) => {
    if (frame[0] === 1) queueMicrotask(() => socket.deliver(new Uint8Array([2])));
    if (frame[0] === 3) queueMicrotask(() => socket.deliver(new Uint8Array([accept ? 4 : 9])));
  };
  return socket;
}

function fakeDevice(): PairedDevice & { reconnects: string[]; handshakes: FakeHandshake[] } {
  const reconnects: string[] = [];
  const handshakes: FakeHandshake[] = [];
  return {
    deviceId: "dev",
    daemonPk: "pk",
    reconnects,
    handshakes,
    exportRecord: () => new Uint8Array(97),
    rooms: () => [ROOM_A, ROOM_B],
    reconnect(room) {
      reconnects.push(room);
      const handshake = new FakeHandshake();
      handshakes.push(handshake);
      return handshake;
    },
    free() {},
  };
}

/** A LAN plugin that knows `endpoint` and opens sockets only for tags in `open`. */
function fakeLan(options: { endpoint?: LanEndpoint | null; open?: Record<string, FakeSocket> }) {
  const opened: Array<{ path: string; hubId: string; endpoint: LanEndpoint }> = [];
  const resolved: Array<{ service: string; hubId: string }> = [];
  const lan: LanTransport = {
    async resolve(service, hubId) {
      resolved.push({ service, hubId });
      return options.endpoint === undefined ? ENDPOINT : options.endpoint;
    },
    async open(endpoint, path, hubId) {
      opened.push({ path, hubId, endpoint });
      const socket = options.open?.[path];
      if (!socket) throw new RelayError("unreachable");
      return socket;
    },
  };
  return { lan, opened, resolved };
}

describe("LAN tag and service", () => {
  it("matches the daemon's lan_tag test vector byte for byte", async () => {
    assert.equal(await lanTag(VECTOR_ROOM), VECTOR_TAG);
    assert.notEqual(await lanTag(ROOM_A), ROOM_A);
    await assert.rejects(lanTag("not a room"), RelayError);
  });

  it("derives the same DNS-SD service type as the daemon", () => {
    assert.equal(lanServiceType("acme"), "_acme-lan._tcp.local.");
    assert.equal(lanServiceType("Acme"), "_acme-lan._tcp.local.");
    assert.equal(lanServiceType("a-very-long-brand"), "_a-very-long-lan._tcp.local.");
    assert.equal(lanServiceType("x_y.z"), "_xyz-lan._tcp.local.");
    assert.equal(lanServiceType("--"), "_hub-lan._tcp.local.");
  });

  it("accepts only a well-formed hub from GET /devices/lan", () => {
    assert.equal(parseLanInfo({ enabled: false }), null);
    assert.deepEqual(parseLanInfo({ enabled: true, hub_id: HUB.hubId, port: 47480, service: HUB.service }), HUB);
    for (const bad of [
      { enabled: true, hub_id: "short", service: HUB.service },
      { enabled: true, hub_id: HUB.hubId, service: "_x._udp.local." },
      { enabled: true, hub_id: HUB.hubId, service: "_evil\"lan._tcp.local." },
      { enabled: true, hub_id: HUB.hubId + "x", service: HUB.service },
      null,
      "enabled",
    ]) {
      assert.throws(() => parseLanInfo(bad), TypeError, JSON.stringify(bad));
    }
    assert.equal(isLanHub({ hubId: HUB.hubId, service: HUB.service }), true);
  });
});

describe("lanConnector", () => {
  it("opens this hour's tag pinned to hub_id and runs the ordinary reconnect handshake", async () => {
    const socket = daemonSocket();
    const tagA = await lanTag(ROOM_A);
    const { lan, opened, resolved } = fakeLan({ open: { [`/v1/lan/${tagA}`]: socket } });
    const device = fakeDevice();
    const connect = lanConnector({ device, lan, hub: () => HUB, now: NOW });
    const connection = await connect(new AbortController().signal);
    assert.deepEqual(resolved, [{ service: HUB.service, hubId: HUB.hubId }]);
    assert.deepEqual(opened, [{ path: `/v1/lan/${tagA}`, hubId: HUB.hubId, endpoint: ENDPOINT }]);
    assert.ok(!opened[0]!.path.includes(ROOM_A), "the room itself never crosses the LAN");
    assert.deepEqual(device.reconnects, [ROOM_A]);
    assert.deepEqual(socket.sent, [new Uint8Array([1]), new Uint8Array([3])]);
    assert.equal(connection.socket, socket);
    assert.ok(device.handshakes[0]!.freed, "handshake state is wiped");
  });

  it("falls back to the previous hour's tag when the daemon does not know this hour's", async () => {
    const tagB = await lanTag(ROOM_B);
    const { lan, opened } = fakeLan({ open: { [`/v1/lan/${tagB}`]: daemonSocket() } });
    const device = fakeDevice();
    await lanConnector({ device, lan, hub: () => HUB, now: NOW })(new AbortController().signal);
    assert.equal(opened.length, 2);
    assert.deepEqual(device.reconnects, [ROOM_B]);
  });

  it("does nothing on the network without a learned hub, and fails fast when none is advertised", async () => {
    const { lan, opened, resolved } = fakeLan({});
    const device = fakeDevice();
    await assert.rejects(lanConnector({ device, lan, hub: () => null })(new AbortController().signal), RelayError);
    assert.deepEqual(resolved, []);
    const absent = fakeLan({ endpoint: null });
    await assert.rejects(lanConnector({ device, lan: absent.lan, hub: () => HUB })(new AbortController().signal), RelayError);
    assert.deepEqual(absent.opened, []);
    const forged = { hubId: "x", service: HUB.service };
    await assert.rejects(lanConnector({ device, lan, hub: () => forged })(new AbortController().signal), RelayError);
    assert.deepEqual(opened, []);
  });

  it("fails closed when the LAN peer cannot complete the handshake", async () => {
    const tagA = await lanTag(ROOM_A);
    const socket = daemonSocket(false);
    const { lan } = fakeLan({ open: { [`/v1/lan/${tagA}`]: socket } });
    const device = fakeDevice();
    await assert.rejects(lanConnector({ device, lan, hub: () => HUB, now: NOW })(new AbortController().signal), (error) =>
      error instanceof RelayError,
    );
    assert.ok(socket.closed);
    assert.ok(device.handshakes[0]!.freed);
  });
});

/** Timers the test fires by hand. */
function manualTimers() {
  let pending: { callback: () => void; ms: number } | null = null;
  const timers: Timers = {
    setTimeout(callback, ms) {
      pending = { callback, ms };
      return pending;
    },
    clearTimeout(handle) {
      if (handle === pending) pending = null;
    },
  };
  return {
    timers,
    get pending() {
      return pending;
    },
    fire() {
      const timer = pending;
      pending = null;
      timer?.callback();
    },
  };
}

interface Attempt {
  signal: AbortSignal;
  resolve(connection: Connection): void;
  reject(error: unknown): void;
}

/** A connector whose attempts the test settles by hand. */
function controlled() {
  const attempts: Attempt[] = [];
  const connect: Connect = (signal) =>
    new Promise<Connection>((resolve, reject) => {
      attempts.push({ signal, resolve, reject });
    });
  return { connect, attempts };
}

function connection(): Connection & { session: FakeSession; socket: FakeSocket } {
  return { socket: new FakeSocket(), session: FakeSession.pair()[0] };
}

const tick = () => new Promise((resolve) => setImmediate(resolve));

describe("dualPathConnector", () => {
  it("gives the LAN a 200 ms head start and never dials the relay when the LAN wins in time", async () => {
    const clock = manualTimers();
    const lan = controlled();
    const relay = controlled();
    const paths: string[] = [];
    const connect = dualPathConnector({ relay: relay.connect, lan: lan.connect, timers: clock.timers, onPath: (p) => paths.push(p) });
    const result = connect(new AbortController().signal);
    assert.equal(clock.pending?.ms, LAN_HEAD_START_MS);
    assert.equal(LAN_HEAD_START_MS, 200);
    const direct = connection();
    lan.attempts[0]!.resolve(direct);
    assert.equal(await result, direct);
    assert.equal(relay.attempts.length, 0, "the relay was never dialled");
    assert.equal(clock.pending, null, "the head-start timer is cleared");
    assert.deepEqual(paths, ["lan"]);
  });

  it("dials the relay in parallel after the head start; the first handshake wins and the loser is wiped", async () => {
    const clock = manualTimers();
    const lan = controlled();
    const relay = controlled();
    const paths: string[] = [];
    const connect = dualPathConnector({ relay: relay.connect, lan: lan.connect, timers: clock.timers, onPath: (p) => paths.push(p) });
    const result = connect(new AbortController().signal);
    await tick();
    assert.equal(relay.attempts.length, 0, "not before the head start");
    clock.fire();
    assert.equal(relay.attempts.length, 1, "relay dialled at 200 ms");
    assert.equal(lan.attempts[0]!.signal.aborted, false, "the LAN keeps trying in parallel");
    const viaRelay = connection();
    relay.attempts[0]!.resolve(viaRelay);
    assert.equal(await result, viaRelay);
    assert.deepEqual(paths, ["relay"]);
    assert.equal(lan.attempts[0]!.signal.aborted, true, "the LAN attempt is told to stop");
    // The LAN handshake finishes anyway: its socket is closed and its keys wiped.
    const late = connection();
    lan.attempts[0]!.resolve(late);
    await tick();
    assert.ok(late.socket.closed);
    assert.ok(late.session.freed);
  });

  it("closes the losing LAN socket and wipes its handshake at once, not at the handshake timeout", async () => {
    const clock = manualTimers();
    const tagA = await lanTag(ROOM_A);
    // A LAN peer that accepts the socket but never answers the hello.
    const silent = new FakeSocket();
    const { lan } = fakeLan({ open: { [`/v1/lan/${tagA}`]: silent } });
    const device = fakeDevice();
    const relay = controlled();
    const result = dualPathConnector({
      relay: relay.connect,
      lan: lanConnector({ device, lan, hub: () => HUB, now: NOW }),
      timers: clock.timers,
    })(new AbortController().signal);
    // The tag is hashed on another thread, so this takes real time, not a number of ticks.
    const deadline = Date.now() + 5_000;
    while (silent.sent.length === 0 && Date.now() < deadline) await new Promise((resolve) => setTimeout(resolve, 1));
    assert.deepEqual(silent.sent, [new Uint8Array([1])], "the LAN handshake is under way");
    const started = Date.now();
    clock.fire();
    const viaRelay = connection();
    relay.attempts[0]!.resolve(viaRelay);
    assert.equal(await result, viaRelay);
    await tick();
    await tick();
    assert.ok(silent.closed, "the losing LAN socket is closed");
    assert.ok(device.handshakes[0]!.freed, "its handshake keys are wiped");
    assert.ok(Date.now() - started < 1_000, "without waiting out the 10 s handshake timeout");
  });

  it("dials the relay at once when the LAN fails before the head start (away from home)", async () => {
    const clock = manualTimers();
    const lan = controlled();
    const relay = controlled();
    const connect = dualPathConnector({ relay: relay.connect, lan: lan.connect, timers: clock.timers });
    const result = connect(new AbortController().signal);
    lan.attempts[0]!.reject(new RelayError("unreachable"));
    await tick();
    assert.equal(relay.attempts.length, 1);
    assert.equal(clock.pending, null, "the head start is no longer waited out");
    const viaRelay = connection();
    relay.attempts[0]!.resolve(viaRelay);
    assert.equal(await result, viaRelay);
  });

  it("works 100% offline: LAN wins even when the relay is down", async () => {
    const clock = manualTimers();
    const lan = controlled();
    const relay = controlled();
    const connect = dualPathConnector({ relay: relay.connect, lan: lan.connect, timers: clock.timers });
    const result = connect(new AbortController().signal);
    clock.fire();
    relay.attempts[0]!.reject(new RelayError("unreachable"));
    await tick();
    const direct = connection();
    lan.attempts[0]!.resolve(direct);
    assert.equal(await result, direct);
  });

  it("fails with the relay's outcome only; a hostile LAN can never cause `rejected`", async () => {
    for (const [lanError, relayError, expected] of [
      ["rejected", "unreachable", "unreachable"],
      ["protocol", "unreachable", "unreachable"],
      ["unreachable", "rejected", "rejected"],
    ] as const) {
      const clock = manualTimers();
      const lan = controlled();
      const relay = controlled();
      const result = dualPathConnector({ relay: relay.connect, lan: lan.connect, timers: clock.timers })(
        new AbortController().signal,
      );
      lan.attempts[0]!.reject(new RelayError(lanError));
      await tick();
      relay.attempts[0]!.reject(new RelayError(relayError));
      await assert.rejects(result, (error) => error instanceof RelayError && error.code === expected);
    }
  });

  it("keeps the relay's outcome when a hostile LAN fails last", async () => {
    const clock = manualTimers();
    const lan = controlled();
    const relay = controlled();
    const result = dualPathConnector({ relay: relay.connect, lan: lan.connect, timers: clock.timers })(
      new AbortController().signal,
    );
    clock.fire();
    relay.attempts[0]!.reject(new RelayError("unreachable"));
    await tick();
    lan.attempts[0]!.reject(new RelayError("rejected"));
    await assert.rejects(result, (error) => error instanceof RelayError && error.code === "unreachable");
  });

  it("is the plain relay connector without a LAN path", async () => {
    const relay = controlled();
    const paths: string[] = [];
    const result = dualPathConnector({ relay: relay.connect, lan: null, onPath: (p) => paths.push(p) })(new AbortController().signal);
    const viaRelay = connection();
    relay.attempts[0]!.resolve(viaRelay);
    assert.equal(await result, viaRelay);
    assert.deepEqual(paths, ["relay"]);
  });

  it("stops both paths when the caller aborts", async () => {
    const clock = manualTimers();
    const lan = controlled();
    const relay = controlled();
    const abort = new AbortController();
    const result = dualPathConnector({ relay: relay.connect, lan: lan.connect, timers: clock.timers })(abort.signal);
    clock.fire();
    abort.abort();
    await assert.rejects(result, RelayError);
    assert.ok(lan.attempts[0]!.signal.aborted && relay.attempts[0]!.signal.aborted);
    const late = connection();
    relay.attempts[0]!.resolve(late);
    await tick();
    assert.ok(late.socket.closed && late.session.freed, "a connection finished after the abort is wiped");
  });
});
