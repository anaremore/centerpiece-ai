import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { RelayUrlError, clientRoomUrl, isValidRelayUrl, normalizeRelayUrl } from "./relayUrl.ts";

const ROOM = "A".repeat(43);

describe("relay URL rules (same as core-e2ee check_relay_url)", () => {
  it("accepts wss to any host and plaintext ws only to this machine", () => {
    for (const url of [
      "wss://relay.example",
      "wss://relay.example:443",
      "wss://relay.example/base",
      "wss://[2001:db8::1]:8443",
      "ws://127.0.0.1:8080",
      "ws://[::1]:8080",
      "ws://localhost",
    ]) {
      assert.ok(isValidRelayUrl(url), url);
    }
  });

  it("refuses plaintext to other hosts and anything that is not a plain URL", () => {
    for (const url of [
      "ws://relay.example",
      "ws://relay.example:443",
      "ws://127.0.0.1.evil.example",
      "ws://localhost.evil.example",
      "ws://LOCALHOST",
      "ws://10.0.0.1",
      "ws://[::2]",
      "http://relay.example",
      "https://relay.example",
      "wss://",
      "wss://:443",
      "wss://relay.example:0",
      "wss://relay.example:99999",
      "wss://relay.example:-1",
      "wss://user@relay.example",
      "wss://relay.example?x=1",
      "wss://relay.example#x",
      "wss://relay.example/%2e%2e",
      "wss://relay example",
      "wss://[::1",
      "WSS://relay.example",
      " wss://relay.example",
      "",
    ]) {
      assert.equal(isValidRelayUrl(url), false, url);
    }
  });

  it("normalises trailing slashes and refuses with a typed error", () => {
    assert.equal(normalizeRelayUrl(" wss://relay.example/ "), "wss://relay.example");
    assert.throws(() => normalizeRelayUrl("ws://relay.example"), RelayUrlError);
  });

  it("builds the client room URL only from a valid relay and room", () => {
    assert.equal(clientRoomUrl("wss://relay.example/", ROOM), `wss://relay.example/v1/room/${ROOM}/client`);
    assert.throws(() => clientRoomUrl("ws://relay.example", ROOM), RelayUrlError);
    assert.throws(() => clientRoomUrl("wss://relay.example", `${ROOM}/../daemon`), RangeError);
    assert.throws(() => clientRoomUrl("wss://relay.example", ROOM.slice(1)), RangeError);
  });
});
