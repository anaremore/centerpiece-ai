import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { capacitorLanTransport, isLanEndpoint, isLanIpLiteral, MAX_LAN_MESSAGE, type NativeLanTransportPlugin } from "./lanTransport.ts";

const HUB = "h".repeat(42) + "A";
const SERVICE = "_acme-lan._tcp.local.";
const PATH = "/v1/lan/" + "t".repeat(42) + "A";
const ENDPOINT = { host: "192.168.1.20", port: 47480 };

type Listener = (data: { id?: unknown; data?: unknown; invalid?: unknown }) => void;

function fakePlugin(options: { found?: unknown; openFails?: boolean; openNever?: boolean } = {}) {
  const calls: Array<{ method: string; options: unknown }> = [];
  const listeners = new Map<string, Listener>();
  const plugin: NativeLanTransportPlugin = {
    async resolve(o) {
      calls.push({ method: "resolve", options: o });
      return (options.found ?? null) as never;
    },
    open(o) {
      calls.push({ method: "open", options: o });
      if (options.openNever) return new Promise(() => {});
      return options.openFails ? Promise.reject(new Error("unavailable")) : Promise.resolve();
    },
    async send(o) {
      calls.push({ method: "send", options: o });
    },
    async close(o) {
      calls.push({ method: "close", options: o });
    },
    addListener(event, listener) {
      listeners.set(event, listener);
      return { remove() {} };
    },
  };
  return { plugin, calls, emit: (event: string, data: Parameters<Listener>[0]) => listeners.get(event)?.(data) };
}

const signal = () => new AbortController().signal;

describe("LAN guard (mirrors lan_guard::is_lan_unicast_ip)", () => {
  it("accepts RFC 1918 and ULA literals only", () => {
    for (const ok of ["10.0.0.2", "172.16.5.4", "172.31.255.1", "192.168.1.20", "fd00::2", "fc12:3456::1"]) {
      assert.equal(isLanIpLiteral(ok), true, ok);
    }
    for (const bad of [
      "8.8.8.8",
      "127.0.0.1",
      "0.0.0.0",
      "169.254.1.1",
      "100.64.0.1",
      "172.32.0.1",
      "192.169.0.1",
      "224.0.0.251",
      "255.255.255.255",
      "::1",
      "::",
      "fe80::1",
      "2001:db8::1",
      "::ffff:192.168.1.20",
      "::192.168.1.20",
      "hub.local",
      "192.168.1.20.nip.io",
      "192.168.1.020",
      " 192.168.1.20",
      "[fd00::2]",
      42,
      null,
    ]) {
      assert.equal(isLanIpLiteral(bad), false, String(bad));
    }
    assert.equal(isLanEndpoint({ host: "192.168.1.20", port: 80 }), false, "privileged ports are refused");
    assert.equal(isLanEndpoint({ host: "192.168.1.20", port: 70000 }), false);
    assert.equal(isLanEndpoint(ENDPOINT), true);
  });
});

describe("capacitorLanTransport", () => {
  it("resolves only a LAN endpoint the native browse found", async () => {
    const found = fakePlugin({ found: ENDPOINT });
    assert.deepEqual(await capacitorLanTransport(found.plugin).resolve(SERVICE, HUB, signal()), ENDPOINT);
    for (const hostile of [{ host: "8.8.8.8", port: 47480 }, { host: "evil.example", port: 47480 }, { host: "10.0.0.1" }, null]) {
      const { plugin } = fakePlugin({ found: hostile });
      assert.equal(await capacitorLanTransport(plugin).resolve(SERVICE, HUB, signal()), null, JSON.stringify(hostile));
    }
  });

  it("never asks the native side about a malformed service or hub", async () => {
    const { plugin, calls } = fakePlugin({ found: ENDPOINT });
    const transport = capacitorLanTransport(plugin);
    assert.equal(await transport.resolve("_acme._udp.local.", HUB, signal()), null);
    assert.equal(await transport.resolve(SERVICE, "short", signal()), null);
    assert.deepEqual(calls, []);
  });

  it("refuses a public address, another path or a malformed pin before the native side opens anything", async () => {
    const { plugin, calls } = fakePlugin();
    const transport = capacitorLanTransport(plugin);
    for (const [endpoint, path, pin] of [
      [{ host: "8.8.8.8", port: 47480 }, PATH, HUB],
      [{ host: "127.0.0.1", port: 47480 }, PATH, HUB],
      [ENDPOINT, "/api/v1/health", HUB],
      [ENDPOINT, `/v1/room/${"A".repeat(43)}/client`, HUB],
      [ENDPOINT, PATH + "?x", HUB],
      [ENDPOINT, PATH, "pin"],
    ] as const) {
      await assert.rejects(transport.open(endpoint, path, pin, signal()));
    }
    assert.deepEqual(calls, []);
  });

  it("opens with an id it chose, carries binary frames both ways and reports the end", async () => {
    const { plugin, calls, emit } = fakePlugin();
    const socket = await capacitorLanTransport(plugin).open(ENDPOINT, PATH, HUB, signal());
    const opened = calls.find((c) => c.method === "open")!.options as { id: string; host: string; pin: string };
    assert.match(opened.id, /^lan-\d+$/);
    assert.equal(opened.host, ENDPOINT.host);
    assert.equal(opened.pin, HUB);
    // Held until someone listens, then delivered in order.
    emit("lanMessage", { id: opened.id, data: btoa("\u0002") });
    emit("lanMessage", { id: "lan-999", data: btoa("x") });
    const got: string[] = [];
    socket.listen({
      message: (frame) => got.push(`m${frame[0]}`),
      invalid: () => got.push("invalid"),
      closed: () => got.push("closed"),
    });
    socket.send(new Uint8Array([1, 2]));
    assert.deepEqual(calls.at(-1), { method: "send", options: { id: opened.id, data: btoa("\u0001\u0002") } });
    emit("lanMessage", { id: opened.id, invalid: true });
    emit("lanMessage", { id: opened.id, data: "@@not base64@@" });
    emit("lanMessage", { id: opened.id, data: btoa("x".repeat(MAX_LAN_MESSAGE + 1)) });
    emit("lanClosed", { id: opened.id });
    emit("lanMessage", { id: opened.id, data: btoa("\u0003") });
    assert.deepEqual(got, ["m2", "invalid", "invalid", "invalid", "closed"]);
    assert.throws(() => socket.send(new Uint8Array([1])));
  });

  it("refuses to send an oversized frame", async () => {
    const { plugin } = fakePlugin();
    const socket = await capacitorLanTransport(plugin).open(ENDPOINT, PATH, HUB, signal());
    assert.throws(() => socket.send(new Uint8Array(MAX_LAN_MESSAGE + 1)));
  });

  it("closes the native socket when opening fails or is abandoned", async () => {
    const failing = fakePlugin({ openFails: true });
    await assert.rejects(capacitorLanTransport(failing.plugin).open(ENDPOINT, PATH, HUB, signal()));
    assert.equal(failing.calls.at(-1)?.method, "close");

    const hanging = fakePlugin({ openNever: true });
    const abort = new AbortController();
    const opening = capacitorLanTransport(hanging.plugin).open(ENDPOINT, PATH, HUB, abort.signal);
    await new Promise((resolve) => setImmediate(resolve));
    abort.abort();
    await assert.rejects(opening);
    assert.equal(hanging.calls.at(-1)?.method, "close", "a socket that opens late is closed natively");
  });
});
