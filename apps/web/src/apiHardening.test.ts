import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  assertionToJson,
  attestationToJson,
  base64urlToBytes,
  bytesToBase64url,
  createHardeningApi,
  creationOptionsFromJson,
  devicePatchBody,
  isAllowedPickerUri,
  type JsonCall,
  requestOptionsFromJson,
} from "./apiHardening.ts";

interface Sent {
  method: string;
  path: string;
  body?: unknown;
}

function recorder(answer: unknown = {}) {
  const sent: Sent[] = [];
  const call: JsonCall = async <T>(method: string, path: string, body?: unknown) => {
    sent.push(body === undefined ? { method, path } : { method, path, body });
    return answer as T;
  };
  return { sent, call };
}

function buffer(bytes: number[]): ArrayBuffer {
  return new Uint8Array(bytes).buffer;
}

describe("base64url <-> bytes", () => {
  it("round-trips every byte value and every length remainder", () => {
    const all = Uint8Array.from({ length: 256 }, (_, i) => i);
    for (let len = 0; len <= all.length; len++) {
      const slice = all.slice(0, len);
      const text = bytesToBase64url(slice);
      assert.match(text, /^[A-Za-z0-9_-]*$/, "url-safe and unpadded");
      assert.deepEqual([...base64urlToBytes(text)], [...slice]);
    }
  });

  it("uses the url-safe alphabet where standard base64 has + and /", () => {
    // 0xfb 0xff 0xbf is "+/+/" in standard base64.
    assert.equal(bytesToBase64url(new Uint8Array([0xfb, 0xff, 0xbf])), "-_-_");
    assert.deepEqual([...base64urlToBytes("-_-_")], [0xfb, 0xff, 0xbf]);
  });

  it("accepts padding but refuses standard-alphabet and impossible lengths", () => {
    assert.deepEqual([...base64urlToBytes("AQ==")], [1]);
    assert.throws(() => base64urlToBytes("+/+/"));
    assert.throws(() => base64urlToBytes("A"));
    assert.throws(() => base64urlToBytes("AQ AQ"));
  });

  it("encodes only the viewed bytes of a typed-array view", () => {
    const backing = new Uint8Array([9, 1, 2, 3, 9]);
    assert.equal(bytesToBase64url(backing.subarray(1, 4)), bytesToBase64url(new Uint8Array([1, 2, 3])));
  });
});

describe("WebAuthn options and credentials", () => {
  it("decodes challenge, user id and excluded credential ids for create()", () => {
    const options = creationOptionsFromJson({
      publicKey: {
        rp: { id: "localhost", name: "app" },
        challenge: "AAEC",
        user: { id: "_w", name: "u", displayName: "U" },
        pubKeyCredParams: [{ type: "public-key", alg: -7 }],
        excludeCredentials: [{ type: "public-key", id: "BAU" }],
      },
    });
    const pk = options.publicKey!;
    assert.deepEqual([...new Uint8Array(pk.challenge as ArrayBuffer)], [0, 1, 2]);
    assert.deepEqual([...new Uint8Array(pk.user.id as ArrayBuffer)], [0xff]);
    assert.deepEqual([...new Uint8Array(pk.excludeCredentials![0]!.id as ArrayBuffer)], [4, 5]);
    assert.equal(pk.user.displayName, "U");
    assert.deepEqual(pk.pubKeyCredParams, [{ type: "public-key", alg: -7 }]);
  });

  it("decodes challenge and allowed credential ids for get()", () => {
    const options = requestOptionsFromJson({
      publicKey: {
        challenge: "AAEC",
        rpId: "localhost",
        allowCredentials: [{ type: "public-key", id: "BAU" }],
        userVerification: "required",
      },
    });
    const pk = options.publicKey!;
    assert.deepEqual([...new Uint8Array(pk.challenge as ArrayBuffer)], [0, 1, 2]);
    assert.deepEqual([...new Uint8Array(pk.allowCredentials![0]!.id as ArrayBuffer)], [4, 5]);
    assert.equal(pk.userVerification, "required");
  });

  it("encodes a registration as webauthn-rs RegisterPublicKeyCredential", () => {
    const json = attestationToJson({
      id: "cred",
      rawId: buffer([0xfb, 0xff]),
      type: "public-key",
      response: { attestationObject: buffer([1, 2, 3]), clientDataJSON: buffer([123, 125]) },
    });
    assert.deepEqual(json, {
      id: "cred",
      rawId: "-_8",
      type: "public-key",
      response: { attestationObject: "AQID", clientDataJSON: "e30" },
      extensions: {},
    });
  });

  it("encodes an assertion as webauthn-rs PublicKeyCredential, userHandle optional", () => {
    const base = {
      id: "cred",
      rawId: buffer([1]),
      type: "public-key",
      response: {
        authenticatorData: buffer([2]),
        clientDataJSON: buffer([3]),
        signature: buffer([4]),
        userHandle: buffer([5]) as ArrayBuffer | null,
      },
    };
    assert.deepEqual(assertionToJson(base).response, {
      authenticatorData: "Ag",
      clientDataJSON: "Aw",
      signature: "BA",
      userHandle: "BQ",
    });
    assert.equal(
      assertionToJson({ ...base, response: { ...base.response, userHandle: null } }).response
        .userHandle,
      null,
    );
  });
});

describe("picker_uri validation", () => {
  it("allows https links on the two Google Photos picker hosts", () => {
    assert.ok(isAllowedPickerUri("https://photos.google.com/picker/abc"));
    assert.ok(isAllowedPickerUri("https://photospicker.google.com/session/xyz?x=1"));
  });

  for (const bad of [
    "http://photos.google.com/picker/abc",
    "https://photos.google.com.evil.example/picker",
    "https://evil.example/?u=https://photos.google.com/",
    "https://photos.google.com:8443/picker",
    "https://user:pw@photos.google.com/picker",
    "https://user@photos.google.com/picker",
    " https://photos.google.com/picker",
    "https://photos.google.com/pi\ncker",
    "https://photos.google.com/pi\tcker",
    "javascript:alert(1)",
    "//photos.google.com/picker",
    `https://photos.google.com/${"a".repeat(2048)}`,
    "",
  ]) {
    it(`refuses ${JSON.stringify(bad.slice(0, 60))}`, () => {
      assert.equal(isAllowedPickerUri(bad), false);
    });
  }

  it("refuses non-strings", () => {
    assert.equal(isAllowedPickerUri(undefined), false);
    assert.equal(isAllowedPickerUri(42), false);
  });

  it("startGooglePhotosSession refuses a session whose link is not a picker link", async () => {
    const { call } = recorder({ session_id: "s1", picker_uri: "https://evil.example/picker" });
    await assert.rejects(createHardeningApi(call).startGooglePhotosSession("primary"));
  });

  it("startGooglePhotosSession posts to the slug's session route and returns the checked link", async () => {
    const { sent, call } = recorder({
      session_id: "s-1_A",
      picker_uri: "https://photos.google.com/picker/abc",
      polling_config: {},
    });
    const session = await createHardeningApi(call).startGooglePhotosSession("a/b");
    assert.deepEqual(sent, [{ method: "POST", path: "/connectors/google/a%2Fb/photos/session" }]);
    assert.deepEqual(session, {
      session_id: "s-1_A",
      picker_uri: "https://photos.google.com/picker/abc",
    });
  });

  it("importGooglePhotosSession posts to the import route and refuses a bad session id", async () => {
    const { sent, call } = recorder({ status: "imported", imported: 3, duplicates: 0, errors: 0 });
    const api = createHardeningApi(call);
    assert.deepEqual(await api.importGooglePhotosSession("primary", "s-1"), {
      status: "imported",
      imported: 3,
      duplicates: 0,
      errors: 0,
    });
    assert.deepEqual(sent, [
      { method: "POST", path: "/connectors/google/primary/photos/session/s-1/import" },
    ]);
    await assert.rejects(api.importGooglePhotosSession("primary", "../../devices"));
    assert.equal(sent.length, 1, "nothing sent for a bad id");
  });
});

describe("request shaping", () => {
  it("forgetRecent posts exactly { window }", async () => {
    const { sent, call } = recorder({ window: "15m", since: "", deleted: {}, total: 0 });
    const api = createHardeningApi(call);
    await api.forgetRecent("15m");
    await api.forgetRecent("1h");
    assert.deepEqual(sent, [
      { method: "POST", path: "/privacy/forget-recent", body: { window: "15m" } },
      { method: "POST", path: "/privacy/forget-recent", body: { window: "1h" } },
    ]);
  });

  it("forgetRecent sends nothing for any other window", async () => {
    const { sent, call } = recorder();
    await assert.rejects(createHardeningApi(call).forgetRecent("24h" as never));
    assert.equal(sent.length, 0);
  });

  it("patchDevice sends only the given fields, trimmed, to PATCH /devices/:id", async () => {
    const { sent, call } = recorder({});
    const api = createHardeningApi(call);
    await api.patchDevice("d-1", { name: "  Kitchen  " });
    await api.patchDevice("d-1", { role: "voice_satellite" });
    await api.patchDevice("d/2", { name: "Phone", role: "companion", platform: "ios" });
    assert.deepEqual(sent, [
      { method: "PATCH", path: "/devices/d-1", body: { name: "Kitchen" } },
      { method: "PATCH", path: "/devices/d-1", body: { role: "voice_satellite" } },
      {
        method: "PATCH",
        path: "/devices/d%2F2",
        body: { name: "Phone", role: "companion", platform: "ios" },
      },
    ]);
  });

  it("patchDevice refuses an empty patch, a blank name and an unknown role", () => {
    assert.throws(() => devicePatchBody({}));
    assert.throws(() => devicePatchBody({ name: "   " }));
    assert.throws(() => devicePatchBody({ role: "admin" as never }));
  });

  it("passkey routes", async () => {
    const { sent, call } = recorder({ passkeys: [] });
    const login = recorder({});
    const api = createHardeningApi(call, login.call);
    await api.listPasskeys();
    await api.startPasskeyRegister(" Laptop ");
    await api.finishPasskeyRegister("c1", attestationToJson({
      id: "i",
      rawId: buffer([1]),
      type: "public-key",
      response: { attestationObject: buffer([1]), clientDataJSON: buffer([1]) },
    }));
    await api.deletePasskey("p-1");
    await api.startPasskeyLogin();
    assert.deepEqual(
      sent.map(({ method, path }) => `${method} ${path}`),
      [
        "GET /auth/passkeys",
        "POST /auth/passkey/register/start",
        "POST /auth/passkey/register/finish",
        "DELETE /auth/passkey/p-1",
      ],
    );
    assert.deepEqual(sent[1]!.body, { label: "Laptop" });
    assert.equal((sent[2]!.body as { challenge_id: string }).challenge_id, "c1");
    assert.deepEqual(login.sent, [{ method: "POST", path: "/auth/passkey/login/start" }]);
  });
});
