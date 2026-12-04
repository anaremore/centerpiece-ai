import { useCallback, useEffect, useRef, useState } from "react";

/** Asks the shell to show the setup wizard again (Privacy & Devices → Run setup wizard). */
export const OPEN_SETUP_EVENT = "setup:open";

export function message(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

/**
 * Loads data on mount and whenever `key` changes. An answer that was overtaken by a newer request is
 * dropped, and earlier data stays visible while new data loads.
 */
export function useResource<T>(load: () => Promise<T>, key = "") {
  const [data, setData] = useState<T>();
  const [error, setError] = useState<string>();
  const latest = useRef(0);
  const loader = useRef(load);
  loader.current = load;

  const reload = useCallback(async () => {
    const request = ++latest.current;
    try {
      const next = await loader.current();
      if (request !== latest.current) return;
      setData(next);
      setError(undefined);
    } catch (cause) {
      if (request === latest.current) setError(message(cause));
    }
  }, []);

  useEffect(() => {
    void reload();
    return () => {
      latest.current++;
    };
  }, [reload, key]);

  return { data, error, reload, setData };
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
