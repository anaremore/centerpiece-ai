import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { FakeDaemon, settle, text } from "./fakes.ts";
import { type Connect, RelayError, RelayRpcTransport } from "./transport.ts";
import {
  KIND_BODY,
  KIND_END,
  KIND_HEAD,
  KIND_RESET,
  MAX_CHUNK_LEN,
  MAX_CONCURRENT_REQUESTS,
  MAX_REQUEST_BODY,
  encodeFrame,
} from "./wire.ts";

const T0 = 1_800_000_000;

/** A transport whose connections are fake daemons, one per `connect`. */
function setup(options: { now?: () => number; maxResponseBytes?: number } = {}) {
  const daemons: FakeDaemon[] = [];
  let failNext: RelayError | null = null;
  let rejected = 0;
  const connect: Connect = async () => {
    if (failNext) {
      const error = failNext;
      failNext = null;
      throw error;
    }
    const daemon = new FakeDaemon();
    daemons.push(daemon);
    return daemon.connection;
  };
  const transport = new RelayRpcTransport({
    connect,
    now: options.now ?? (() => T0),
    onRejected: () => rejected++,
    maxResponseBytes: options.maxResponseBytes,
  });
  return {
    transport,
    daemons,
    last: () => daemons.at(-1)!,
    failNextConnect: (error: RelayError) => {
      failNext = error;
    },
    rejections: () => rejected,
  };
}

const get = (path: string, signal?: AbortSignal) => ({ method: "GET", path, signal });

async function rejectsWith(promise: Promise<unknown>, code: string) {
  await assert.rejects(promise, (error: unknown) => error instanceof RelayError && error.code === code);
}

describe("RelayRpcTransport framing", () => {
  it("sends head and end in the frozen format and reads the answer", async () => {
    const { transport, last } = setup();
    const pending = transport.request(get("/api/v1/tasks?limit=5"));
    await settle();
    const daemon = last();
    const head = new TextEncoder().encode('{"method":"GET","path":"/api/v1/tasks?limit=5"}');
    assert.deepEqual(daemon.received, [
      { kind: KIND_HEAD, id: 1, payload: head },
      { kind: KIND_END, id: 1, payload: new Uint8Array() },
    ]);
    daemon.respond(1, 200, '{"tasks":[]}');
    const response = await pending;
    assert.equal(response.status, 200);
    assert.equal(response.contentType, "application/json");
    assert.equal(await text(response.body), '{"tasks":[]}');
  });

  it("splits request bodies into chunks of at most 48 KiB", async () => {
    const { transport, last } = setup();
    const body = new Uint8Array(2 * MAX_CHUNK_LEN + 10).map((_, i) => i % 251);
    void transport.request({ method: "POST", path: "/api/v1/memory", body });
    await settle();
    const daemon = last();
    assert.deepEqual(daemon.kinds(1), [KIND_HEAD, KIND_BODY, KIND_BODY, KIND_BODY, KIND_END]);
    assert.deepEqual(daemon.bodyOf(1).map((chunk) => chunk.length), [MAX_CHUNK_LEN, MAX_CHUNK_LEN, 10]);
    const joined = new Uint8Array(body.length);
    let at = 0;
    for (const chunk of daemon.bodyOf(1)) {
      joined.set(chunk, at);
      at += chunk.length;
    }
    assert.deepEqual(joined, body);
  });

  it("carries a voice memo's content type and source in the head", async () => {
    const { transport, last } = setup();
    void transport.request({
      method: "POST",
      path: "/api/v1/audio/memo",
      body: new Uint8Array([1, 2]),
      contentType: "audio/wav",
      audioSource: "meeting_feed",
    });
    await settle();
    assert.deepEqual(last().heads(), [
      {
        id: 1,
        method: "POST",
        path: "/api/v1/audio/memo",
        content_type: "audio/wav",
        audio_source: "meeting_feed",
      },
    ]);
  });

  it("refuses request bodies over the daemon's limit without sending anything", async () => {
    const { transport, daemons } = setup();
    const body = new Uint8Array(MAX_REQUEST_BODY + 1);
    await rejectsWith(transport.request({ method: "POST", path: "/api/v1/audio/memo", body }), "too_large");
    assert.equal(daemons.length, 0);
  });
});

describe("RelayRpcTransport multiplexing", () => {
  it("runs concurrent requests over one session with increasing ids and interleaved answers", async () => {
    const { transport, daemons, last } = setup();
    const a = transport.request(get("/api/v1/a"));
    const b = transport.request(get("/api/v1/b"));
    const c = transport.request(get("/api/v1/c"));
    await settle();
    assert.equal(daemons.length, 1, "one connection for all three");
    const daemon = last();
    assert.deepEqual(
      daemon.heads().map((head) => [head.id, head.path]),
      [
        [1, "/api/v1/a"],
        [2, "/api/v1/b"],
        [3, "/api/v1/c"],
      ],
    );
    // Answers out of order, with their parts interleaved.
    daemon.send(KIND_HEAD, 3, new TextEncoder().encode('{"status":200,"content_type":"text/event-stream"}'));
    daemon.send(KIND_HEAD, 1, new TextEncoder().encode('{"status":404,"content_type":null}'));
    daemon.body(3, "event: delta\n");
    daemon.respond(2, 201, "two");
    daemon.body(3, "data: {}\n\n");
    daemon.body(1, "one");
    daemon.send(KIND_END, 3);
    daemon.send(KIND_END, 1);
    const [ra, rb, rc] = await Promise.all([a, b, c]);
    assert.deepEqual([ra.status, rb.status, rc.status], [404, 201, 200]);
    assert.equal(ra.contentType, null);
    assert.equal(await text(ra.body), "one");
    assert.equal(await text(rb.body), "two");
    assert.equal(await text(rc.body), "event: delta\ndata: {}\n\n");
  });

  it("streams a body as it arrives", async () => {
    const { transport, last } = setup();
    const pending = transport.request(get("/api/v1/chat"));
    await settle();
    const daemon = last();
    daemon.send(KIND_HEAD, 1, new TextEncoder().encode('{"status":200,"content_type":"text/event-stream"}'));
    const reader = (await pending).body.getReader();
    daemon.body(1, "first");
    assert.equal(new TextDecoder().decode((await reader.read()).value), "first");
    daemon.body(1, "second");
    assert.equal(new TextDecoder().decode((await reader.read()).value), "second");
    daemon.send(KIND_END, 1);
    assert.equal((await reader.read()).done, true);
  });

  it(`keeps at most ${MAX_CONCURRENT_REQUESTS} requests open and starts the next when one ends`, async () => {
    const { transport, last } = setup();
    const pending = Array.from({ length: MAX_CONCURRENT_REQUESTS + 2 }, (_, i) =>
      transport.request(get(`/api/v1/r${i}`)),
    );
    for (const request of pending) request.catch(() => {});
    await settle();
    const daemon = last();
    assert.equal(daemon.heads().length, MAX_CONCURRENT_REQUESTS);
    daemon.respond(1, 200, "");
    await settle();
    assert.equal(daemon.heads().length, MAX_CONCURRENT_REQUESTS + 1);
    daemon.reset(2);
    await settle();
    assert.equal(daemon.heads().length, MAX_CONCURRENT_REQUESTS + 2);
    assert.equal((await pending[0]!).status, 200);
    await rejectsWith(pending[1]!, "incomplete");
  });
});

describe("RelayRpcTransport cancellation", () => {
  it("sends a reset when aborted before the answer, ignores late parts and keeps the session", async () => {
    const { transport, daemons, last } = setup();
    const controller = new AbortController();
    const pending = transport.request(get("/api/v1/slow", controller.signal));
    await settle();
    const daemon = last();
    controller.abort();
    await assert.rejects(pending, { name: "AbortError" });
    assert.deepEqual(daemon.kinds(1), [KIND_HEAD, KIND_END, KIND_RESET]);
    // Parts the daemon had already sent are ignored, not treated as a violation.
    daemon.respond(1, 200, "late");
    const next = transport.request(get("/api/v1/next"));
    await settle();
    daemon.respond(2, 200, "ok");
    assert.equal(await text((await next).body), "ok");
    assert.equal(daemons.length, 1);
    assert.equal(daemon.session.aborted, null);
  });

  it("sends a reset and errors the body when aborted while streaming", async () => {
    const { transport, last } = setup();
    const controller = new AbortController();
    const pending = transport.request(get("/api/v1/chat", controller.signal));
    await settle();
    const daemon = last();
    daemon.send(KIND_HEAD, 1, new TextEncoder().encode('{"status":200,"content_type":"text/event-stream"}'));
    const reader = (await pending).body.getReader();
    daemon.body(1, "partial");
    await reader.read();
    controller.abort();
    await assert.rejects(reader.read(), { name: "AbortError" });
    assert.equal(daemon.kinds(1).at(-1), KIND_RESET);
  });

  it("sends a reset when the reader cancels the body", async () => {
    const { transport, last } = setup();
    const pending = transport.request(get("/api/v1/chat"));
    await settle();
    const daemon = last();
    daemon.send(KIND_HEAD, 1, new TextEncoder().encode('{"status":200,"content_type":null}'));
    await (await pending).body.cancel();
    assert.equal(daemon.kinds(1).at(-1), KIND_RESET);
  });

  it("does not send anything for a request aborted before it started", async () => {
    const { transport, daemons } = setup();
    const controller = new AbortController();
    controller.abort();
    await assert.rejects(transport.request(get("/api/v1/x", controller.signal)), { name: "AbortError" });
    assert.equal(daemons.length, 0);
  });

  it("drops a queued request that is aborted while waiting for a slot", async () => {
    const { transport, last } = setup();
    for (let i = 0; i < MAX_CONCURRENT_REQUESTS; i++) void transport.request(get(`/api/v1/r${i}`));
    const controller = new AbortController();
    const queued = transport.request(get("/api/v1/queued", controller.signal));
    await settle();
    controller.abort();
    await assert.rejects(queued, { name: "AbortError" });
    last().respond(1, 200, "");
    await settle();
    assert.ok(!last().heads().some((head) => head.path === "/api/v1/queued"));
  });
});

describe("RelayRpcTransport fails closed", () => {
  async function violation(provoke: (daemon: FakeDaemon) => void) {
    const { transport, daemons, last } = setup();
    const a = transport.request(get("/api/v1/a"));
    const b = transport.request(get("/api/v1/b"));
    await settle();
    const daemon = last();
    provoke(daemon);
    await rejectsWith(a, "protocol");
    await rejectsWith(b, "protocol");
    assert.ok(daemon.device.freed, "session keys are wiped");
    assert.ok(daemon.socket.closed, "socket is closed");
    // The next request starts over with a fresh handshake.
    const next = transport.request(get("/api/v1/next"));
    await settle();
    assert.equal(daemons.length, 2);
    last().respond(1, 200, "fresh");
    assert.equal(await text((await next).body), "fresh");
  }

  it("on an unknown message kind", () => violation((d) => d.raw(new Uint8Array([9, 0, 0, 0, 1]))));
  it("on a message shorter than its prefix", () => violation((d) => d.raw(new Uint8Array([1, 0, 0]))));
  it("on an end with a payload", () => violation((d) => d.raw(new Uint8Array([3, 0, 0, 0, 1, 0]))));
  it("on an oversized body chunk", () =>
    violation((d) => {
      const message = new Uint8Array(5 + MAX_CHUNK_LEN + 1);
      message.set([KIND_BODY, 0, 0, 0, 1]);
      d.raw(message);
    }));
  it("on an answer to a request that was never sent", () => violation((d) => d.respond(7, 200, "")));
  it("on request id 0", () => violation((d) => d.respond(0, 200, "")));
  it("on a body before the head", () => violation((d) => d.body(1, "x")));
  it("on an end before the head", () => violation((d) => d.send(KIND_END, 1)));
  it("on a second head", async () => {
    const { transport, last } = setup();
    const pending = transport.request(get("/api/v1/a"));
    await settle();
    const daemon = last();
    const head = new TextEncoder().encode('{"status":200,"content_type":null}');
    daemon.send(KIND_HEAD, 1, head);
    const body = (await pending).body;
    daemon.send(KIND_HEAD, 1, head);
    await assert.rejects(text(body), (error: unknown) => error instanceof RelayError && error.code === "protocol");
    assert.ok(daemon.device.freed);
  });
  for (const head of ['{"status":"200"}', '{"status":99,"content_type":null}', "[]", "{", '{"status":200,"content_type":1}']) {
    it(`on a malformed response head ${head}`, () =>
      violation((d) => d.send(KIND_HEAD, 1, new TextEncoder().encode(head))));
  }
  it("on a replayed session frame", () =>
    violation((d) => {
      const frame = d.session.seal(encodeFrame(KIND_HEAD, 1, new TextEncoder().encode("{}")));
      d.socket.deliver(frame);
      d.socket.deliver(frame);
    }));
  it("on a frame from another session", () =>
    violation((d) => {
      const other = new FakeDaemon();
      d.socket.deliver(other.session.seal(encodeFrame(KIND_END, 1)));
    }));
  it("on a reflected frame (our own direction)", () =>
    violation((d) => d.socket.deliver(d.socket.sent[0]!)));
  it("on a text message", () => violation((d) => d.socket.deliverText()));

  it("refuses an answer that grows past the limit and resets it", async () => {
    const { transport, last } = setup({ maxResponseBytes: 8 });
    const pending = transport.request(get("/api/v1/big"));
    await settle();
    const daemon = last();
    daemon.send(KIND_HEAD, 1, new TextEncoder().encode('{"status":200,"content_type":null}'));
    const reader = (await pending).body.getReader();
    daemon.body(1, "12345");
    assert.equal((await reader.read()).value?.length, 5);
    daemon.body(1, "6789");
    await assert.rejects(reader.read(), (error: unknown) => error instanceof RelayError && error.code === "too_large");
    assert.equal(daemon.kinds(1).at(-1), KIND_RESET);
  });
});

describe("RelayRpcTransport connection loss and revocation", () => {
  it("fails open requests when the relay cuts the connection without an authenticated close", async () => {
    const { transport, daemons, last } = setup();
    const pending = transport.request(get("/api/v1/a"));
    await settle();
    const daemon = last();
    daemon.socket.drop();
    await rejectsWith(pending, "connection_lost");
    assert.equal(daemon.device.aborted, "truncated", "a cut connection is reported as truncated");
    assert.ok(daemon.device.freed);
    const next = transport.request(get("/api/v1/b"));
    await settle();
    assert.equal(daemons.length, 2, "reconnects on the next request");
    last().respond(1, 200, "back");
    assert.equal((await next).status, 200);
  });

  it("answers the daemon's close with its own and reconnects on the next request", async () => {
    const { transport, daemons, last } = setup();
    const first = transport.request(get("/api/v1/a"));
    await settle();
    const daemon = last();
    daemon.respond(1, 200, "done");
    const open = transport.request(get("/api/v1/b"));
    await settle();
    daemon.close();
    await rejectsWith(open, "connection_lost");
    assert.equal((await first).status, 200);
    assert.ok(daemon.closeReceived, "our authenticated close was sent");
    assert.ok(daemon.device.freed);
    void transport.request(get("/api/v1/c"));
    await settle();
    assert.equal(daemons.length, 2);
  });

  it("stops connecting after a rejected handshake until retry()", async () => {
    const { transport, daemons, last, failNextConnect, rejections } = setup();
    const first = transport.request(get("/api/v1/a"));
    await settle();
    last().socket.drop();
    await rejectsWith(first, "connection_lost");
    failNextConnect(new RelayError("rejected"));
    await rejectsWith(transport.request(get("/api/v1/b")), "rejected");
    assert.equal(transport.state, "rejected");
    assert.equal(rejections(), 1);
    // No further dialling: fails at once.
    await rejectsWith(transport.request(get("/api/v1/c")), "rejected");
    assert.equal(daemons.length, 1);
    assert.equal(rejections(), 1);
    transport.retry();
    const again = transport.request(get("/api/v1/d"));
    await settle();
    assert.equal(daemons.length, 2);
    last().respond(1, 200, "");
    assert.equal((await again).status, 200);
  });

  it("reports an unreachable daemon and tries again on the next request", async () => {
    const { transport, daemons, failNextConnect } = setup();
    failNextConnect(new RelayError("unreachable"));
    await rejectsWith(transport.request(get("/api/v1/a")), "unreachable");
    assert.equal(transport.state, "open");
    void transport.request(get("/api/v1/b"));
    await settle();
    assert.equal(daemons.length, 1);
  });

  it("shares one connection attempt between concurrent requests", async () => {
    const { transport, daemons } = setup();
    void transport.request(get("/api/v1/a"));
    void transport.request(get("/api/v1/b"));
    await settle();
    assert.equal(daemons.length, 1);
  });

  it("close() sends an authenticated close, wipes the keys and refuses new requests", async () => {
    const { transport, last } = setup();
    const pending = transport.request(get("/api/v1/a"));
    await settle();
    const daemon = last();
    transport.close();
    await rejectsWith(pending, "connection_lost");
    assert.ok(daemon.closeReceived);
    assert.ok(daemon.device.freed);
    await rejectsWith(transport.request(get("/api/v1/b")), "closed");
  });
});

describe("RelayRpcTransport never leaves a request hanging (review finding B2)", () => {
  /** 16 requests in flight and one waiting for a slot. */
  async function saturated() {
    const harness = setup();
    const active = Array.from({ length: MAX_CONCURRENT_REQUESTS }, (_, i) =>
      harness.transport.request(get(`/api/v1/r${i}`)),
    );
    const queued = harness.transport.request(get("/api/v1/queued"));
    for (const request of [...active, queued]) request.catch(() => {});
    await settle();
    assert.equal(harness.last().heads().length, MAX_CONCURRENT_REQUESTS);
    return { ...harness, active, queued };
  }

  it("fails a queued request when the connection is torn down (path A)", async () => {
    const { last, active, queued } = await saturated();
    const daemon = last();
    daemon.socket.deliverText();
    await rejectsWith(queued, "protocol");
    for (const request of active) await rejectsWith(request, "protocol");
    assert.ok(!daemon.heads().some((head) => head.path === "/api/v1/queued"), "nothing sent on the dead connection");
  });

  it("fails a queued request when the relay cuts the connection", async () => {
    const { last, queued } = await saturated();
    last().socket.drop();
    await rejectsWith(queued, "connection_lost");
  });

  it("fails a queued request when the daemon closes its side", async () => {
    const { last, queued } = await saturated();
    last().close();
    await rejectsWith(queued, "connection_lost");
  });

  it("fails a queued request when the transport is closed", async () => {
    const { transport, queued } = await saturated();
    transport.close();
    await rejectsWith(queued, "connection_lost");
  });

  it("moves a request to a new connection if its connection ends in the same tick (path B)", async () => {
    const { transport, daemons, last } = setup();
    const first = transport.request(get("/api/v1/a"));
    await settle();
    last().respond(1, 200, "");
    await first;
    const pending = transport.request(get("/api/v1/b"));
    // Before `request` resumes from waiting for the connection.
    daemons[0]!.socket.deliverText();
    await settle();
    assert.equal(daemons.length, 2);
    assert.deepEqual(daemons[1]!.heads().map((head) => head.path), ["/api/v1/b"]);
    last().respond(1, 200, "moved");
    assert.equal(await text((await pending).body), "moved");
  });

  it("refuses a request whose transport is closed in the same tick", async () => {
    const { transport, last } = setup();
    const first = transport.request(get("/api/v1/a"));
    await settle();
    last().respond(1, 200, "");
    await first;
    const pending = transport.request(get("/api/v1/b"));
    transport.close();
    await rejectsWith(pending, "closed");
  });

  it("settles a request whose first write finds the connection already gone", async () => {
    const { transport, last } = setup();
    const first = transport.request(get("/api/v1/a"));
    await settle();
    const daemon = last();
    daemon.respond(1, 200, "");
    await first;
    // The socket refuses to send without having told anyone it closed.
    daemon.socket.closed = true;
    await rejectsWith(transport.request(get("/api/v1/b")), "connection_lost");
  });
});

describe("RelayRpcTransport hourly rooms", () => {
  it("moves an idle connection to a new handshake when the hour changes", async () => {
    let now = T0;
    const { transport, daemons, last } = setup({ now: () => now });
    const first = transport.request(get("/api/v1/a"));
    await settle();
    last().respond(1, 200, "");
    await first;
    now = T0 + 3600;
    const second = transport.request(get("/api/v1/b"));
    await settle();
    assert.equal(daemons.length, 2);
    assert.ok(daemons[0]!.closeReceived, "the old session was closed cleanly");
    assert.ok(daemons[0]!.device.freed);
    assert.deepEqual(daemons[1]!.heads().map((head) => head.id), [1], "ids start over");
    last().respond(1, 200, "");
    assert.equal((await second).status, 200);
  });

  it("keeps a busy connection across the hour so streams are not cut", async () => {
    let now = T0;
    const { transport, daemons, last } = setup({ now: () => now });
    const streaming = transport.request(get("/api/v1/chat"));
    await settle();
    now = T0 + 3600;
    void transport.request(get("/api/v1/b"));
    await settle();
    assert.equal(daemons.length, 1);
    assert.deepEqual(last().heads().map((head) => head.id), [1, 2]);
    last().respond(1, 200, "");
    assert.equal((await streaming).status, 200);
  });
});
