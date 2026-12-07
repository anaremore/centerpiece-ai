import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  canNativeShare,
  type DownloadEnv,
  downloadText,
  REVOKE_AFTER_MS,
  type ShareNavigator,
  type ShareTextData,
  shareText,
} from "./share.ts";

/** Issue #71: the system share sheet and the client-side `.md` download. */

function domError(name: string): Error {
  const error = new Error(name);
  error.name = name;
  return error;
}

describe("canNativeShare", () => {
  it("is true only when navigator.share is a function", () => {
    assert.equal(canNativeShare({ share: async () => {} }), true);
    assert.equal(canNativeShare({}), false);
    assert.equal(canNativeShare(undefined), false);
    assert.equal(canNativeShare({ share: "yes" } as unknown as ShareNavigator), false);
  });

  it("is false under node, which has no navigator.share", () => {
    assert.equal(canNativeShare(), false);
  });
});

describe("shareText", () => {
  it("calls navigator.share with the title and text and reports success", async () => {
    const calls: ShareTextData[] = [];
    const nav: ShareNavigator = { share: async (data) => void calls.push(data) };
    assert.equal(await shareText({ title: "Groceries", text: "Milk\nEggs" }, nav), true);
    assert.deepEqual(calls, [{ title: "Groceries", text: "Milk\nEggs" }]);
  });

  it("leaves out an empty title", async () => {
    const calls: ShareTextData[] = [];
    await shareText({ title: "", text: "hi" }, { share: async (data) => void calls.push(data) });
    assert.deepEqual(calls, [{ text: "hi" }]);
  });

  it("swallows AbortError: closing the share sheet is not an error", async () => {
    const nav: ShareNavigator = {
      share: async () => {
        throw domError("AbortError");
      },
    };
    assert.equal(await shareText({ text: "x" }, nav), false);
  });

  it("rethrows any other failure, e.g. NotAllowedError", async () => {
    const nav: ShareNavigator = {
      share: async () => {
        throw domError("NotAllowedError");
      },
    };
    await assert.rejects(shareText({ text: "x" }, nav), { name: "NotAllowedError" });
  });

  it("returns false without calling anything when unsupported", async () => {
    assert.equal(await shareText({ text: "x" }, {}), false);
    assert.equal(await shareText({ text: "x" }, undefined), false);
  });

  it("returns false without sharing when canShare refuses the data", async () => {
    let shared = false;
    const nav: ShareNavigator = {
      canShare: () => false,
      share: async () => {
        shared = true;
      },
    };
    assert.equal(await shareText({ text: "x" }, nav), false);
    assert.equal(shared, false);
  });
});

describe("downloadText", () => {
  function fakeEnv(clickThrows = false) {
    const log: string[] = [];
    const blobs: Blob[] = [];
    const timers: { fn: () => void; ms: number }[] = [];
    const env: DownloadEnv = {
      createObjectURL: (blob) => {
        blobs.push(blob);
        log.push("create");
        return "blob:test/1";
      },
      revokeObjectURL: (url) => void log.push(`revoke ${url}`),
      clickLink: (url, name) => {
        log.push(`click ${url} ${name}`);
        if (clickThrows) throw new Error("blocked");
      },
      later: (fn, ms) => void timers.push({ fn, ms }),
    };
    return { env, log, blobs, timers };
  }

  it("downloads a Blob of the text under the file name, then revokes the object URL", async () => {
    const { env, log, blobs, timers } = fakeEnv();
    downloadText("groceries.md", "# Groceries\n", undefined, env);
    assert.deepEqual(log, ["create", "click blob:test/1 groceries.md"]);
    assert.equal(blobs.length, 1);
    assert.equal(await blobs[0]?.text(), "# Groceries\n");
    assert.match(blobs[0]?.type ?? "", /^text\/markdown/u);
    assert.equal(timers.length, 1);
    assert.equal(timers[0]?.ms, REVOKE_AFTER_MS);
    timers[0]?.fn();
    assert.deepEqual(log.at(-1), "revoke blob:test/1");
  });

  it("still revokes the object URL when the click throws", () => {
    const { env, log, timers } = fakeEnv(true);
    assert.throws(() => downloadText("a.md", "x", undefined, env), /blocked/u);
    assert.equal(timers.length, 1);
    timers[0]?.fn();
    assert.equal(log.at(-1), "revoke blob:test/1");
  });
});
