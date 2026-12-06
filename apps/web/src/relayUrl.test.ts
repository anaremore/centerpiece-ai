import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { checkRelayUrl, MAX_RELAY_URL_LEN, relayBadge } from "./relayUrl.ts";

/** Issue #42: the relay URL typed in Settings → Devices. */
describe("checkRelayUrl", () => {
  it("accepts wss:// anywhere and plain ws:// only to this machine", () => {
    for (const [raw, url] of [
      ["wss://relay.example.com", "wss://relay.example.com"],
      ["  wss://relay.example.com:8443/  ", "wss://relay.example.com:8443"],
      ["wss://relay.example/base", "wss://relay.example/base"],
      ["ws://127.0.0.1:8787", "ws://127.0.0.1:8787"],
      ["ws://[::1]:8787/", "ws://[::1]:8787"],
      ["ws://localhost", "ws://localhost"],
    ]) {
      assert.deepEqual(checkRelayUrl(raw!), { ok: true, url }, raw);
    }
  });

  it("refuses plaintext to another machine, other schemes and smuggled parts", () => {
    for (const raw of [
      "ws://relay.example",
      "ws://192.168.1.10:8787",
      "ws://127.0.0.1.evil.example",
      "ws://localhost@evil.example",
      "ws://LOCALHOST",
      "http://relay.example",
      "https://relay.example",
      "relay.example",
      "wss://",
      "wss://relay.example?token=x",
      "wss://relay.example#x",
      "wss://user:pass@relay.example",
      "wss://relay.example:0",
      "wss://relay.example:99999",
      "wss://relay .example",
      "wss://relay.example/%2e",
      "",
      "   ",
      `wss://${"a".repeat(MAX_RELAY_URL_LEN)}.example`,
    ]) {
      const check = checkRelayUrl(raw);
      assert.equal(check.ok, false, raw);
      if (!check.ok) assert.ok(check.error.length > 0);
    }
  });

  it("explains why plaintext ws:// is refused", () => {
    const check = checkRelayUrl("ws://relay.example");
    assert.equal(check.ok, false);
    if (!check.ok) assert.match(check.error, /wss:\/\//);
  });
});

describe("relayBadge", () => {
  it("names the state of the relay client", () => {
    assert.deepEqual(relayBadge("connected", false), { label: "Connected", tone: "local" });
    assert.deepEqual(relayBadge("ready", false), { label: "Ready", tone: "local" });
    assert.deepEqual(relayBadge("stopped", false), { label: "Not reachable", tone: "danger" });
    assert.equal(relayBadge("not_configured", false).label, "Not configured");
    // An older daemon reports no state.
    assert.equal(relayBadge(undefined, false).label, "Not configured");
  });

  it("says when config.toml or --local-relay manage the relay", () => {
    assert.equal(relayBadge("connected", true).label, "Managed by config");
    assert.equal(relayBadge("ready", true).label, "Managed by config");
  });
});
