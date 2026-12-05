import { useCallback, useEffect, useRef, useState } from "react";
import { remoteState } from "./relay/remote.ts";

/** Asks the shell to show the setup wizard again (Privacy & Devices → Run setup wizard). */
export const OPEN_SETUP_EVENT = "setup:open";

export function message(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

/** A state update: a new value, or a function of the current one. */
export type Updater<T> = T | undefined | ((prev: T | undefined) => T | undefined);

function resolve<T>(updater: Updater<T>, prev: T | undefined): T | undefined {
  return typeof updater === "function"
    ? (updater as (prev: T | undefined) => T | undefined)(prev)
    : updater;
}

export interface CacheEntry {
  data: unknown;
  updatedAt: number;
}

/**
 * A small stale-while-revalidate store for view data, kept in memory only. Entries beyond `max` are
 * evicted oldest-first. When `scope()` answers differently (a new remote session) everything is
 * dropped, as it is by `clear()` on sign-in, sign-out and lock. A write that carries the
 * `generation` of an earlier clear is ignored, so a late answer or rollback cannot bring data back.
 */
export function createSwrCache(max = 64, scope: () => string = () => "") {
  const entries = new Map<string, CacheEntry>();
  let current: string | undefined;
  let generation = 0;

  function clear() {
    entries.clear();
    generation += 1;
  }

  function sync() {
    const next = scope();
    if (next === current) return;
    if (current !== undefined) clear();
    current = next;
  }

  return {
    get(key: string): CacheEntry | undefined {
      sync();
      return entries.get(key);
    },
    /** Stores `data` (or removes the key for `undefined`) unless `at` is a stale generation. */
    set(key: string, data: unknown, at?: number) {
      sync();
      if (at !== undefined && at !== generation) return;
      entries.delete(key); // Re-inserting moves the key to the newest end.
      if (data === undefined) return;
      entries.set(key, { data, updatedAt: Date.now() });
      while (entries.size > max) entries.delete(entries.keys().next().value as string);
    },
    clear,
    get generation() {
      sync();
      return generation;
    },
    get size() {
      return entries.size;
    },
  };
}

/** View data kept across tab switches. Scoped to the remote session, so a new pairing starts empty. */
export const swrCache = createSwrCache(64, () => {
  const remote = remoteState();
  return `${remote.mode}:${remote.epoch}`;
});

/** Wipes every cached answer from memory. */
export function clearResourceCache() {
  swrCache.clear();
}

/**
 * Applies `apply` at once, then runs `commit`. If `commit` fails, `revert` undoes the change and the
 * error is rethrown. `revert` should undo only this change, so rows changed meanwhile keep theirs.
 */
export async function optimistic<T>(
  mutate: (updater: Updater<T>) => void,
  apply: (prev: T | undefined) => T | undefined,
  revert: (prev: T | undefined) => T | undefined,
  commit: () => Promise<unknown>,
): Promise<void> {
  mutate(apply);
  try {
    await commit();
  } catch (cause) {
    mutate(revert);
    throw cause;
  }
}

/**
 * Loads data on mount and whenever `key` changes. An answer that was overtaken by a newer request is
 * dropped, and earlier data stays visible while new data loads.
 *
 * With `cacheKey`, the last answer for (`cacheKey`, `key`) shows at once on the next mount and is
 * refreshed quietly in the background. `mutate` changes the data and the cache together, for
 * optimistic updates; it also drops any load still in flight, which was asked before the change.
 */
export function useResource<T>(load: () => Promise<T>, key = "", cacheKey?: string) {
  const slot = cacheKey === undefined ? undefined : `${cacheKey}\u0000${key}`;
  const [data, setState] = useState<T | undefined>(() =>
    slot === undefined ? undefined : (swrCache.get(slot)?.data as T | undefined),
  );
  const [error, setError] = useState<string>();
  const latest = useRef(0);
  const loader = useRef(load);
  loader.current = load;
  const current = useRef(data);
  const where = useRef({ slot, generation: swrCache.generation });

  const store = useCallback((updater: Updater<T>): T | undefined => {
    const next = resolve(updater, current.current);
    current.current = next;
    setState(next);
    const { slot, generation } = where.current;
    if (slot !== undefined) swrCache.set(slot, next, generation);
    return next;
  }, []);

  /** Sets the data (and its cache entry) now and returns the new value. */
  const mutate = useCallback(
    (updater: Updater<T>): T | undefined => {
      latest.current++;
      return store(updater);
    },
    [store],
  );

  const reload = useCallback(async () => {
    const request = ++latest.current;
    try {
      const next = await loader.current();
      if (request !== latest.current) return;
      store(next);
      setError(undefined);
    } catch (cause) {
      if (request === latest.current) setError(message(cause));
    }
  }, [store]);

  useEffect(() => {
    where.current = { slot, generation: swrCache.generation };
    const hit = slot === undefined ? undefined : swrCache.get(slot);
    if (hit && hit.data !== current.current) {
      current.current = hit.data as T;
      setState(hit.data as T);
    }
    void reload();
    return () => {
      latest.current++;
    };
  }, [reload, key, slot]);

  return { data, error, reload, mutate, setData: mutate };
}

/** Runs one user action at a time and keeps its error for display. */
export function useAction() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();
  const running = useRef(false);

  const run = useCallback(async (action: () => Promise<unknown>) => {
    if (running.current) return;
    running.current = true;
    setBusy(true);
    setError(undefined);
    try {
      await action();
    } catch (cause) {
      setError(message(cause));
    } finally {
      running.current = false;
      setBusy(false);
    }
  }, []);

  return { busy, error, run };
}

/** Whole seconds until `deadline`, down to 0. */
export function useSecondsLeft(deadline: string): number {
  const left = () => Math.max(0, Math.ceil((Date.parse(deadline) - Date.now()) / 1000));
  const [seconds, setSeconds] = useState(left);
  useEffect(() => {
    setSeconds(left());
    const timer = setInterval(() => setSeconds(left()), 1000);
    return () => clearInterval(timer);
  }, [deadline]);
  return seconds;
}

export function useDebounced<T>(value: T, delay = 200): T {
  const [settled, setSettled] = useState(value);
  useEffect(() => {
    const timer = setTimeout(() => setSettled(value), delay);
    return () => clearTimeout(timer);
  }, [value, delay]);
  return settled;
}
