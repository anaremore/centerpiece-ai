import { useCallback, useEffect, useMemo, useRef, useState, useSyncExternalStore } from "react";
import { remoteState } from "./relay/remote.ts";

/** The sections of Settings. `connections` and `models` exist on this machine (loopback) only. */
export type SettingsTab = "connections" | "models" | "usage" | "notifications" | "privacy" | "devices";

/** Asks the shell to open Settings, optionally at one tab (`CustomEvent<SettingsTab | undefined>`). */
export const OPEN_SETTINGS_EVENT = "settings:open";

/**
 * Opens Settings at `tab`. A stable top-level function, so passing it (or a top-level wrapper) as a
 * callback never breaks the memoization of the components that receive it.
 */
export function openSettings(tab?: SettingsTab) {
  window.dispatchEvent(new CustomEvent<SettingsTab | undefined>(OPEN_SETTINGS_EVENT, { detail: tab }));
}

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

export type SwrCache = ReturnType<typeof createSwrCache>;

/**
 * The state behind one `useResource`, kept free of React so it can be tested on its own. Each
 * (`id`, cache `slot`) pair is one view of the data, such as one filter; `select` switches between
 * them. A `mutate` is bound to the slot it was made for: once the view has moved on, it updates only
 * that slot's cache entry, and neither touches what is on screen nor cancels the new slot's load.
 */
export function createResourceStore<T>(cache: SwrCache = swrCache) {
  let data: T | undefined;
  /** The id whose answer `data` is; differs from the active id while a new slot loads. */
  let owner: string | undefined;
  let active: { id: string; slot?: string; generation: number } | undefined;
  let request = 0;
  const listeners = new Set<() => void>();
  const publish = () => listeners.forEach((listener) => listener());

  return {
    subscribe(listener: () => void) {
      listeners.add(listener);
      return () => {
        listeners.delete(listener);
      };
    },
    snapshot: () => data,
    /** Makes (`id`, `slot`) current. A cached answer shows at once; otherwise earlier data stays. */
    select(id: string, slot?: string) {
      if (active?.id === id) return;
      request++; // A late answer for the earlier slot must not land in this one.
      active = { id, slot, generation: cache.generation };
      const hit = slot === undefined ? undefined : cache.get(slot);
      if (hit) {
        data = hit.data as T;
        owner = id;
      }
    },
    begin: () => ++request,
    cancel() {
      request++;
    },
    isLatest: (ask: number) => ask === request,
    /** Keeps a load's answer if no newer request or switch overtook it. */
    settle(ask: number, next: T): boolean {
      if (ask !== request || !active) return false;
      data = next;
      owner = active.id;
      if (active.slot !== undefined) cache.set(active.slot, next, active.generation);
      publish();
      return true;
    },
    /** A `mutate` for (`id`, `slot`) that sets the data and its cache entry, returning the result. */
    mutator(id: string, slot?: string) {
      const generation = cache.generation;
      return (updater: Updater<T>): T | undefined => {
        if (active?.id !== id) {
          const hit = slot === undefined ? undefined : cache.get(slot);
          if (!hit) return undefined;
          const next = resolve(updater, hit.data as T);
          cache.set(slot!, next, generation);
          return next;
        }
        const next = resolve(updater, data);
        data = next;
        // Rows still on screen from another slot are never cached under this one, and the load
        // for this slot goes on; once this slot's own answer is in, older loads are dropped.
        if (owner === id) {
          request++;
          if (active.slot !== undefined) cache.set(active.slot, next, active.generation);
        }
        publish();
        return next;
      };
    },
  };
}

/**
 * Loads data on mount and whenever `key` changes. An answer that was overtaken by a newer request is
 * dropped, and earlier data stays visible while new data loads.
 *
 * With `cacheKey`, the last answer for (`cacheKey`, `key`) shows at once on the next mount and is
 * refreshed quietly in the background. `mutate` changes the data and the cache together, for
 * optimistic updates, and is bound to the `key` it was rendered with (see `createResourceStore`).
 */
export function useResource<T>(load: () => Promise<T>, key = "", cacheKey?: string) {
  const slot = cacheKey === undefined ? undefined : `${cacheKey}\u0000${key}`;
  const [store] = useState(() => createResourceStore<T>());
  store.select(key, slot);
  const data = useSyncExternalStore(store.subscribe, store.snapshot);
  const [error, setError] = useState<string>();
  const loader = useRef(load);
  loader.current = load;
  const mutate = useMemo(() => store.mutator(key, slot), [store, key, slot]);

  const reload = useCallback(async () => {
    const request = store.begin();
    try {
      const next = await loader.current();
      if (store.settle(request, next)) setError(undefined);
    } catch (cause) {
      if (store.isLatest(request)) setError(message(cause));
    }
  }, [store]);

  useEffect(() => {
    void reload();
    return store.cancel;
  }, [reload, store, key]);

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
