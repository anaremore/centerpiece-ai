import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import type { ConfiguredConnector, GoogleAccount } from "../api.ts";
import {
  connectedDomains,
  CONNECTED_STARTERS,
  MAX_STARTERS,
  pickStarters,
  UNIVERSAL_STARTERS,
} from "./starters.ts";

/** Issue #66: capability-aware starters of an empty chat. */

function connector(kind: ConfiguredConnector["kind"], running = true): ConfiguredConnector {
  return { kind, slug: kind, origin: "vault", preset: null, running };
}

function google(status: GoogleAccount["status"], scopes: GoogleAccount["scopes"]): GoogleAccount {
  return { slug: "me", status, scopes, has_client: true };
}

const prompts = (domains: Parameters<typeof pickStarters>[0]) =>
  pickStarters(domains).map((starter) => starter.prompt);

describe("pickStarters", () => {
  it("offers no Email, Calendar or Finance starter on a hub with nothing connected", () => {
    const shown = pickStarters(new Set());
    assert.equal(shown.length, MAX_STARTERS);
    assert.deepEqual(shown, [...UNIVERSAL_STARTERS]);
    for (const starter of CONNECTED_STARTERS) {
      assert.ok(!prompts(new Set()).includes(starter.prompt), starter.prompt);
    }
  });

  it("adds the starters of connected domains first and keeps a universal one", () => {
    assert.deepEqual(prompts(new Set(["finance", "email"])), [
      "Check my recent emails",
      "How's my spending this week?",
      "What tasks are open?",
      "Show me pictures of red pandas",
    ]);
    const all = pickStarters(new Set(["email", "calendar", "finance", "smart_home", "media"]));
    assert.equal(all.length, MAX_STARTERS);
    assert.ok(all.some((starter) => starter.kind === "tasks"), "always one that works anywhere");
  });

  it("never names the image prompt like a smart-home turn", () => {
    for (const starter of UNIVERSAL_STARTERS) {
      assert.ok(!/\blights?\b/i.test(starter.prompt), starter.prompt);
    }
  });
});

describe("connectedDomains", () => {
  it("counts only running connectors, active Google scopes, paired bridges and Spotify", () => {
    assert.deepEqual(connectedDomains({}), new Set());
    assert.deepEqual(
      connectedDomains({
        connectors: {
          connectors: [],
          configured: [connector("imap"), connector("caldav", false), connector("simplefin")],
        },
      }),
      new Set(["email", "finance"]),
    );
    assert.deepEqual(
      connectedDomains({
        google: {
          accounts: [
            google("active", ["calendar_readonly"]),
            google("reauth_required", ["gmail_readonly"]),
          ],
        },
      }),
      new Set(["calendar"]),
    );
    assert.deepEqual(
      connectedDomains({
        hue: {
          bridges: [
            {
              slug: "hue",
              bridge_id: "001788fffe000001",
              ip: "192.168.1.50",
              connected: false,
              rooms_count: 1,
              lights_count: 2,
            },
          ],
        },
        spotify: {
          redirect_uri: "http://127.0.0.1/cb",
          accounts: [{ slug: "s", status: "client_only", scopes: [], redirect_uri: "x" }],
        },
      }),
      new Set(["smart_home"]),
    );
  });
});

describe("Chat.tsx starters", () => {
  const recovery = readFileSync(new URL("./chat/RecoveryAndStarters.tsx", import.meta.url), "utf8");
  const stream = readFileSync(new URL("./chat/useTurnStream.ts", import.meta.url), "utf8");

  it("no longer hardcodes the four starters and reads what is connected", () => {
    assert.ok(!recovery.includes('prompt: "Check my recent emails"'), "the list lives in starters.ts");
    assert.match(recovery, /pickStarters\(/);
    assert.match(recovery, /connectedDomains\(/);
  });

  it("offers Retry and Models & Voice when the local model server is not reachable", () => {
    assert.match(stream, /"local_server_unreachable"/);
    assert.match(recovery, /openSettings\("models"\)/);
    assert.ok(!recovery.includes("dangerouslySetInnerHTML"));
    assert.ok(!stream.includes("dangerouslySetInnerHTML"));
  });
});
