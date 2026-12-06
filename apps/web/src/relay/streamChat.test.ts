/**
 * Regression test: `streamSseChat` over `relayApiTransport` must read `response.body` only once
 * (the relay adapter's single-use body getter throws `TypeError` on a second read, which `Chat.tsx`
 * surfaced as "The connection to the daemon was lost." right after pairing).
 */
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { relayApiTransport } from "./apiAdapter.ts";
import { FakeDaemon, settle } from "./fakes.ts";
import { RelayRpcTransport } from "./transport.ts";
import { KIND_BODY, KIND_END, KIND_HEAD } from "./wire.ts";

describe("streamSseChat over relayApiTransport", () => {
  it("streams SSE events without double-reading the single-use response body", async () => {
    const daemons: FakeDaemon[] = [];
    const rpc = new RelayRpcTransport({
      connect: async () => {
        const daemon = new FakeDaemon();
        daemons.push(daemon);
        return daemon.connection;
      },
      now: () => 1_800_000_000,
    });
    const api = relayApiTransport(rpc);

    const events: Array<{ type: string; data: unknown }> = [];
    const reading = (async () => {
      for await (const event of api.streamChat(
        { thread_id: "t1", message: "list my lights", target: "auto", use_memory: true },
        new AbortController().signal,
      )) {
        events.push(event);
      }
    })();

    await settle(20);
    const daemon = daemons.at(-1)!;
    const reqId = daemon.heads()[0]!.id;
    daemon.send(
      KIND_HEAD,
      reqId,
      new TextEncoder().encode(JSON.stringify({ status: 200, content_type: "text/event-stream" })),
    );
    daemon.send(
      KIND_BODY,
      reqId,
      new TextEncoder().encode(
        'event: chunk\ndata: {"text":"Living room"}\n\nevent: done\ndata: {"ok":true}\n\n',
      ),
    );
    daemon.send(KIND_END, reqId);

    await reading;
    assert.deepEqual(events, [
      { type: "chunk", data: { text: "Living room" } },
      { type: "done", data: { ok: true } },
    ]);
  });
});
