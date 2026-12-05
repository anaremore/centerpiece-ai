import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  clearResourceCache,
  createSwrCache,
  optimistic,
  swrCache,
  type Updater,
} from "./hooks.ts";

/** A stand-in for `useResource().mutate`: a value and the same updater rules. */
function store<T>(initial: T | undefined) {
  let value = initial;
  return {
    get: () => value,
    mutate: (updater: Updater<T>) => {
      value =
        typeof updater === "function"
          ? (updater as (prev: T | undefined) => T | undefined)(value)
          : updater;
      return value;
    },
  };
}

interface Row {
  id: string;
  done: boolean;
}

const setDone = (id: string, done: boolean) => (rows: Row[] | undefined) =>
  rows?.map((row) => (row.id === id ? { ...row, done } : row));

describe("swr cache", () => {
  it("returns a stored answer at once", () => {
    const cache = createSwrCache();
    assert.equal(cache.get("tasks"), undefined);
    cache.set("tasks", [{ id: "a" }]);
    assert.deepEqual(cache.get("tasks")?.data, [{ id: "a" }]);
    assert.equal(typeof cache.get("tasks")?.updatedAt, "number");
  });

  it("clearResourceCache wipes every entry of the shared cache", () => {
    swrCache.set("pulse\u0000", { insights: ["private"] });
    swrCache.set("tasks\u0000open", [{ title: "private" }]);
    assert.ok(swrCache.size >= 2);
    clearResourceCache();
    assert.equal(swrCache.size, 0);
    assert.equal(swrCache.get("pulse\u0000"), undefined);
    assert.equal(swrCache.get("tasks\u0000open"), undefined);
  });

  it("ignores a write from before a clear, so a late answer cannot bring data back", () => {
    const cache = createSwrCache();
    const before = cache.generation;
    cache.clear();
    cache.set("policy", { leaked: true }, before);
    assert.equal(cache.get("policy"), undefined);
    cache.set("policy", { fresh: true }, cache.generation);
    assert.deepEqual(cache.get("policy")?.data, { fresh: true });
  });

  it("evicts the oldest entries beyond its bound", () => {
    const cache = createSwrCache(3);
    for (const key of ["a", "b", "c", "d", "e"]) cache.set(key, key);
    assert.equal(cache.size, 3);
    assert.equal(cache.get("a"), undefined);
    assert.equal(cache.get("b"), undefined);
    assert.equal(cache.get("e")?.data, "e");
  });

  it("keeps a rewritten key as the newest", () => {
    const cache = createSwrCache(2);
    cache.set("a", 1);
    cache.set("b", 2);
    cache.set("a", 3);
    cache.set("c", 4);
    assert.equal(cache.get("b"), undefined);
    assert.equal(cache.get("a")?.data, 3);
  });

  it("drops an entry set to undefined", () => {
    const cache = createSwrCache();
    cache.set("a", 1);
    cache.set("a", undefined);
    assert.equal(cache.get("a"), undefined);
    assert.equal(cache.size, 0);
  });

  it("starts empty when the scope changes, such as a new remote session", () => {
    let scope = "remote:1";
    const cache = createSwrCache(64, () => scope);
    cache.set("pulse", "from session 1");
    scope = "remote:2";
    assert.equal(cache.get("pulse"), undefined);
    assert.equal(cache.size, 0);
  });
});

describe("optimistic", () => {
  it("applies the change before the request answers and keeps it on success", async () => {
    const rows = store<Row[]>([{ id: "a", done: false }]);
    let release!: () => void;
    const pending = optimistic(rows.mutate, setDone("a", true), setDone("a", false), () => {
      return new Promise<void>((resolve) => (release = resolve));
    });
    assert.deepEqual(rows.get(), [{ id: "a", done: true }]);
    release();
    await pending;
    assert.deepEqual(rows.get(), [{ id: "a", done: true }]);
  });

  it("rolls back and rethrows when the request fails", async () => {
    const rows = store<Row[]>([{ id: "a", done: false }]);
    await assert.rejects(
      optimistic(rows.mutate, setDone("a", true), setDone("a", false), async () => {
        throw new Error("409 pinned in config");
      }),
      /409 pinned in config/,
    );
    assert.deepEqual(rows.get(), [{ id: "a", done: false }]);
  });

  it("rolls back only its own row, so a concurrent change to another row survives", async () => {
    const rows = store<Row[]>([
      { id: "a", done: false },
      { id: "b", done: false },
    ]);
    let failA!: (error: Error) => void;
    const a = optimistic(rows.mutate, setDone("a", true), setDone("a", false), () => {
      return new Promise<void>((_, reject) => (failA = reject));
    });
    const b = optimistic(rows.mutate, setDone("b", true), setDone("b", false), async () => {});
    await b;
    failA(new Error("offline"));
    await assert.rejects(a, /offline/);
    assert.deepEqual(rows.get(), [
      { id: "a", done: false },
      { id: "b", done: true },
    ]);
  });
});
