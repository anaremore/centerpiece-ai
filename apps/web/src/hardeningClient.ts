/** `apiHardening`'s helpers over the app's real transports. */

import { apiJson } from "./api";
import { createHardeningApi, type JsonCall } from "./apiHardening";
import { CSRF_HEADERS } from "./session";

/**
 * The lock screen has no session, so a refusal must not count as "the session ended" (which the
 * shared transport would report): plain same-origin `fetch` with the CSRF header instead.
 */
const ownPage: JsonCall = async <T>(method: string, path: string, body?: unknown) => {
  let response: Response;
  try {
    response = await fetch(`/api/v1${path}`, {
      method,
      credentials: "same-origin",
      headers:
        body === undefined ? CSRF_HEADERS : { ...CSRF_HEADERS, "content-type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new Error("The daemon is not answering. Check that it is running.");
  }
  const payload = await response.json().catch(() => undefined);
  if (!response.ok) {
    throw new Error(
      payload?.error?.message ?? `The daemon answered with status ${response.status}.`,
    );
  }
  return payload as T;
};

/** Authorized calls go over the active transport: loopback session or the E2EE relay. */
export const hardening = createHardeningApi(apiJson, ownPage);
