/**
 * Web images of a `web_images` card (Issue #39b): `fetchMediaBlobOver` over the loopback `fetch`
 * shape, the E2EE relay (a real `RelayRpcTransport` against a fake daemon end) and the desktop
 * companion's native `mediaImage`, plus the wiring of `api.ts` and the desktop transport.
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import type { ApiTransport, TransportResponse } from "../api.ts";
import {
  ApiError,
  fetchMediaBlobOver,
  fetchVaultPhotoBlobOver,
  isMediaImageId,
  isVaultPhotoId,
  MAX_MEDIA_IMAGE_BYTES,
  sniffImageType,
} from "../apiCore.ts";
import { relayApiTransport } from "./apiAdapter.ts";
import { FakeDaemon, settle } from "./fakes.ts";
import { RelayRpcTransport } from "./transport.ts";
import { KIND_BODY, KIND_END, KIND_HEAD } from "./wire.ts";

const PNG = Uint8Array.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 13, 1, 2, 3]);
const JPEG = Uint8Array.from([0xff, 0xd8, 0xff, 0xe0, 0, 16, 0x4a, 0x46]);
const WEBP = Uint8Array.from([...new TextEncoder().encode("RIFF"), 4, 0, 0, 0, ...new TextEncoder().encode("WEBPVP8 ")]);
const SVG = new TextEncoder().encode('<svg xmlns="http://www.w3.org/2000/svg"><script>x</script></svg>');

const source = (path: string) => readFileSync(new URL(path, import.meta.url), "utf8");

/** A transport shaped like the loopback `fetchTransport`: real `Response`s, every request kept. */
function fetchLike(answer: (path: string) => Response) {
  const sent: Array<{ method: string; path: string; body: unknown }> = [];
  const transport: Pick<ApiTransport, "request"> = {
    async request(method, path, body) {
      sent.push({ method, path, body });
      return answer(path) as unknown as TransportResponse;
    },
  };
  return { transport, sent };
}

function relay() {
  const daemons: FakeDaemon[] = [];
  const rpc = new RelayRpcTransport({
    connect: async () => {
      const daemon = new FakeDaemon();
      daemons.push(daemon);
      return daemon.connection;
    },
    now: () => 1_800_000_000,
  });
  return { api: relayApiTransport(rpc), last: () => daemons.at(-1)! };
}

async function bytesOf(blob: Blob | null): Promise<Uint8Array> {
  assert.ok(blob, "expected a Blob");
  return new Uint8Array(await blob.arrayBuffer());
}

describe("web image ids and bytes (Issue #39b)", () => {
  it("accepts only the daemon's opaque ids", () => {
    for (const ok of ["a", "A1_b-2", "x".repeat(64)]) assert.equal(isMediaImageId(ok), true, ok);
    for (const bad of ["", "x".repeat(65), "../health", "a/b", "a?b", "a%2e", "a b", "é", 7, null]) {
      assert.equal(isMediaImageId(bad), false, String(bad));
    }
  });

  it("recognizes PNG, JPEG and WebP by their bytes and nothing else", () => {
    assert.equal(sniffImageType(PNG), "image/png");
    assert.equal(sniffImageType(JPEG), "image/jpeg");
    assert.equal(sniffImageType(WEBP), "image/webp");
    assert.equal(sniffImageType(SVG), null);
    assert.equal(sniffImageType(new Uint8Array()), null);
    assert.equal(sniffImageType(new TextEncoder().encode("GIF89a......")), null);
  });
});

describe("fetchMediaBlobOver (Issue #39b)", () => {
  it("loads a loopback image from the daemon's own route as a typed Blob", async () => {
    const { transport, sent } = fetchLike(() => new Response(PNG, { status: 200 }));
    const blob = await fetchMediaBlobOver(transport, "img_1-A");
    assert.deepEqual(sent, [{ method: "GET", path: "/media/image/img_1-A", body: undefined }]);
    assert.equal(blob?.type, "image/png");
    assert.deepEqual(await bytesOf(blob), PNG);
  });

  it("answers null for an expired image (404) and throws for other failures", async () => {
    const gone = fetchLike(() => new Response('{"error":{"code":"not_found","message":"x"}}', { status: 404 }));
    assert.equal(await fetchMediaBlobOver(gone.transport, "abc"), null);
    const broken = fetchLike(
      () => new Response('{"error":{"code":"internal","message":"boom"}}', { status: 500 }),
    );
    await assert.rejects(fetchMediaBlobOver(broken.transport, "abc"), (error: unknown) => {
      assert.ok(error instanceof ApiError);
      assert.equal(error.code, "internal");
      return true;
    });
  });

  it("never sends a request for a malformed id", async () => {
    const { transport, sent } = fetchLike(() => new Response(PNG));
    for (const id of ["../health", "a/b", "", "x".repeat(65), "a?b=1", "https://evil.example/x.png"]) {
      assert.equal(await fetchMediaBlobOver(transport, id), null, id);
    }
    assert.deepEqual(sent, []);
  });

  it("refuses bytes that are not a raster image, or more than the proxy ever serves", async () => {
    const svg = fetchLike(() => new Response(SVG, { headers: { "content-type": "image/svg+xml" } }));
    assert.equal(await fetchMediaBlobOver(svg.transport, "abc"), null);
    const huge = new Uint8Array(MAX_MEDIA_IMAGE_BYTES + 1);
    huge.set(PNG);
    const big = fetchLike(() => new Response(huge));
    assert.equal(await fetchMediaBlobOver(big.transport, "abc"), null);
    const empty = fetchLike(() => new Response(null, { status: 200 }));
    assert.equal(await fetchMediaBlobOver(empty.transport, "abc"), null);
  });

  it("stops at once when aborted", async () => {
    const { transport, sent } = fetchLike(() => new Response(PNG));
    const controller = new AbortController();
    controller.abort();
    await assert.rejects(fetchMediaBlobOver(transport, "abc", controller.signal));
    assert.deepEqual(sent, []);
  });

  it("loads a remote image over the E2EE relay, its bytes in RPC body frames", async () => {
    const { api, last } = relay();
    const pending = fetchMediaBlobOver(api, "remote_1");
    await settle(20);
    const daemon = last();
    assert.deepEqual(daemon.heads(), [{ id: 1, method: "GET", path: "/api/v1/media/image/remote_1" }]);
    daemon.send(KIND_HEAD, 1, new TextEncoder().encode(JSON.stringify({ status: 200, content_type: "image/jpeg" })));
    daemon.send(KIND_BODY, 1, JPEG.subarray(0, 3));
    daemon.send(KIND_BODY, 1, JPEG.subarray(3));
    daemon.send(KIND_END, 1);
    const blob = await pending;
    assert.equal(blob?.type, "image/jpeg");
    assert.deepEqual(await bytesOf(blob), JPEG);
  });

  it("answers null for an expired image over the relay", async () => {
    const { api, last } = relay();
    const pending = fetchMediaBlobOver(api, "gone");
    await settle(20);
    last().respond(1, 404, '{"error":{"code":"not_found","message":"image not found"}}');
    assert.equal(await pending, null);
  });

  it("uses the desktop companion's native image command when the transport has one", async () => {
    const asked: string[] = [];
    let requests = 0;
    const transport: Pick<ApiTransport, "request" | "mediaImage"> = {
      async request() {
        requests += 1;
        throw new Error("JSON-only transport must not carry an image");
      },
      async mediaImage(id) {
        asked.push(id);
        return id === "here" ? Uint8Array.from(WEBP) : null;
      },
    };
    assert.equal((await fetchMediaBlobOver(transport, "here"))?.type, "image/webp");
    assert.equal(await fetchMediaBlobOver(transport, "gone"), null);
    assert.equal(await fetchMediaBlobOver(transport, "../x"), null);
    assert.deepEqual(asked, ["here", "gone"]);
    assert.equal(requests, 0);
  });
});

describe("web image and Brave Search wiring in api.ts (Issue #39b)", () => {
  const api = source("../api.ts");

  it("sends loopback requests same-origin with the CSRF header, and images by the active transport", () => {
    const fetchTransport = api.slice(api.indexOf("const fetchTransport"), api.indexOf("interface TauriApiResponse"));
    assert.match(fetchTransport, /new Headers\(CSRF_HEADERS\)/u);
    assert.match(fetchTransport, /credentials: "same-origin"/u);
    assert.match(
      api,
      /export function fetchMediaBlob\(id: string, signal\?: AbortSignal\): Promise<Blob \| null> \{\s*return fetchMediaBlobOver\(activeTransport, id, signal\);/u,
    );
  });

  it("reads desktop images as raw bytes from the native `media_image` command", () => {
    const tauri = api.slice(api.indexOf("const tauriTransport"), api.indexOf("let activeTransport"));
    assert.match(tauri, /invoke<unknown>\("media_image", \{ id \}\)/u);
    assert.match(tauri, /if \(cause === TAURI_MEDIA_NOT_FOUND\) return null;/u);
    assert.match(api, /const TAURI_MEDIA_NOT_FOUND = "not_found";/u);
    // The Rust side fails with the same marker for an expired image.
    assert.match(source("../../../desktop-agent/src/ipc.rs"), /pub const MEDIA_NOT_FOUND: &str = "not_found";/u);
  });

  it("matches the daemon's Brave Search routes and payloads", () => {
    assert.match(
      api,
      /braveSearchStatus: \(\) => json<BraveSearchStatus>\("GET", "\/connectors\/brave-search\/status"\)/u,
    );
    assert.match(
      api,
      /saveBraveSearchKey: \(apiKey: string\) =>\s*json<BraveSearchStatus>\("POST", "\/connectors\/brave-search", \{ api_key: apiKey \}\)/u,
    );
    // `DELETE` answers `204 No Content`: no JSON body to parse.
    assert.match(
      api,
      /deleteBraveSearchKey: async \(\) => \{\s*await send\("DELETE", "\/connectors\/brave-search"\);/u,
    );
    const rust = source("../../../../crates/core-api/src/lib.rs");
    assert.match(rust, /"\/connectors\/brave-search\/status", get\(web_images::brave_status\)/u);
    assert.match(rust, /"\/connectors\/brave-search",\s*post\(web_images::brave_save\)\.delete\(web_images::brave_delete\)/u);
    assert.match(rust, /"\/media\/image\/:id", get\(web_images::serve_image\)/u);
    assert.match(source("../../../../crates/core-api/src/web_images.rs"), /pub struct BraveKeyRequest \{[\s\S]*?api_key:/u);
  });

  it("loads vault photos by UUID over loopback, relay, and desktop Tauri command (Issue #114)", async () => {
    const uuid = "12345678-1234-4123-8123-1234567890ab";
    assert.equal(isVaultPhotoId(uuid), true);
    assert.equal(isVaultPhotoId("../etc/passwd"), false);
    assert.equal(isVaultPhotoId("not-a-uuid"), false);

    // Loopback fetch path + 404 handling
    const { transport, sent } = fetchLike(() => new Response(PNG, { status: 200 }));
    const blob = await fetchVaultPhotoBlobOver(transport, uuid);
    assert.deepEqual(sent, [{ method: "GET", path: `/media/vault-photo/${uuid}`, body: undefined }]);
    assert.equal(blob?.type, "image/png");
    assert.equal(await fetchVaultPhotoBlobOver(transport, "not-a-uuid"), null);

    const gone = fetchLike(() => new Response("{}", { status: 404 }));
    assert.equal(await fetchVaultPhotoBlobOver(gone.transport, uuid), null);

    // Tauri native mediaVaultPhoto wiring
    const tauri = api.slice(api.indexOf("const tauriTransport"), api.indexOf("let activeTransport"));
    assert.match(tauri, /invoke<unknown>\("media_vault_photo", \{ id \}\)/u);
    assert.match(
      source("../../../../crates/core-api/src/lib.rs"),
      /"\/media\/vault-photo\/:id", get\(google_photos::serve_vault_photo\)/u,
    );
  });
});
