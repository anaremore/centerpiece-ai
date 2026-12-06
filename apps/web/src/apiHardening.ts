/**
 * Thin typed clients for the #10b / #13d routes (Issue #14b): Google Photos Picker import, panic
 * forget, device metadata and `localhost` passkeys. No business logic: the daemon decides, these
 * only shape requests, check the one link the page opens, and convert WebAuthn binary fields.
 *
 * Nothing here imports the app's runtime, so `node --test` can load it without a browser; the
 * real transport is wired in by `hardeningClient.ts`.
 */

import type { Device } from "./api.ts";
import { emitPrivacyEvent, FORGET_WINDOW_MS } from "./relay/privacyEvents.ts";

/** One JSON request: `method`, path below `/api/v1`, optional body. Throws on a non-2xx answer. */
export type JsonCall = <T>(method: string, path: string, body?: unknown) => Promise<T>;

// ---------------------------------------------------------------------------------------------
// base64url <-> bytes (WebAuthn's binary fields travel as unpadded base64url in `webauthn-rs`)
// ---------------------------------------------------------------------------------------------

const BASE64URL = /^[A-Za-z0-9_-]*={0,2}$/;

export function base64urlToBytes(text: string): Uint8Array<ArrayBuffer> {
  if (!BASE64URL.test(text) || text.replace(/=+$/, "").length % 4 === 1) {
    throw new Error("The daemon sent a malformed passkey challenge.");
  }
  const base64 = text.replace(/=+$/, "").replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(base64 + "=".repeat((4 - (base64.length % 4)) % 4));
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

export function bytesToBase64url(data: ArrayBuffer | ArrayBufferView): string {
  const bytes =
    data instanceof ArrayBuffer
      ? new Uint8Array(data)
      : new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

// ---------------------------------------------------------------------------------------------
// WebAuthn options (daemon JSON -> navigator.credentials) and results (credential -> JSON)
// ---------------------------------------------------------------------------------------------

interface JsonDescriptor {
  type: string;
  id: string;
  transports?: string[];
}

/** `webauthn-rs`'s `CreationChallengeResponse`, as JSON. */
export interface CreationOptionsJson {
  publicKey: Record<string, unknown> & {
    challenge: string;
    user: { id: string; name: string; displayName: string };
    excludeCredentials?: JsonDescriptor[];
  };
}

/** `webauthn-rs`'s `RequestChallengeResponse`, as JSON. */
export interface RequestOptionsJson {
  publicKey: Record<string, unknown> & {
    challenge: string;
    allowCredentials?: JsonDescriptor[];
  };
  mediation?: string;
}

function descriptor(entry: JsonDescriptor): PublicKeyCredentialDescriptor {
  return {
    ...entry,
    type: "public-key",
    id: base64urlToBytes(entry.id),
  } as PublicKeyCredentialDescriptor;
}

export function creationOptionsFromJson(json: CreationOptionsJson): CredentialCreationOptions {
  const { publicKey } = json;
  return {
    publicKey: {
      ...publicKey,
      challenge: base64urlToBytes(publicKey.challenge),
      user: { ...publicKey.user, id: base64urlToBytes(publicKey.user.id) },
      ...(publicKey.excludeCredentials
        ? { excludeCredentials: publicKey.excludeCredentials.map(descriptor) }
        : {}),
    } as unknown as PublicKeyCredentialCreationOptions,
  };
}

export function requestOptionsFromJson(json: RequestOptionsJson): CredentialRequestOptions {
  const { publicKey } = json;
  return {
    publicKey: {
      ...publicKey,
      challenge: base64urlToBytes(publicKey.challenge),
      ...(publicKey.allowCredentials
        ? { allowCredentials: publicKey.allowCredentials.map(descriptor) }
        : {}),
    } as unknown as PublicKeyCredentialRequestOptions,
  };
}

/** The parts of a registration `PublicKeyCredential` this page reads. */
export interface AttestationLike {
  id: string;
  rawId: ArrayBuffer;
  type: string;
  response: { attestationObject: ArrayBuffer; clientDataJSON: ArrayBuffer };
}

/** The parts of a sign-in `PublicKeyCredential` this page reads. */
export interface AssertionLike {
  id: string;
  rawId: ArrayBuffer;
  type: string;
  response: {
    authenticatorData: ArrayBuffer;
    clientDataJSON: ArrayBuffer;
    signature: ArrayBuffer;
    userHandle: ArrayBuffer | null;
  };
}

/** `RegisterPublicKeyCredential` for `webauthn-rs`. Extension outputs are left out (none are used). */
export function attestationToJson(credential: AttestationLike) {
  return {
    id: credential.id,
    rawId: bytesToBase64url(credential.rawId),
    type: credential.type,
    response: {
      attestationObject: bytesToBase64url(credential.response.attestationObject),
      clientDataJSON: bytesToBase64url(credential.response.clientDataJSON),
    },
    extensions: {},
  };
}

/** `PublicKeyCredential` (an assertion) for `webauthn-rs`. */
export function assertionToJson(credential: AssertionLike) {
  const { response } = credential;
  return {
    id: credential.id,
    rawId: bytesToBase64url(credential.rawId),
    type: credential.type,
    response: {
      authenticatorData: bytesToBase64url(response.authenticatorData),
      clientDataJSON: bytesToBase64url(response.clientDataJSON),
      signature: bytesToBase64url(response.signature),
      userHandle: response.userHandle ? bytesToBase64url(response.userHandle) : null,
    },
    extensions: {},
  };
}

/**
 * Passkeys are bound to `rp_id = "localhost"`, so they work only on `http://localhost:<port>` (not
 * `127.0.0.1`, not the remote app) and only where the browser has WebAuthn.
 */
export function passkeysAvailable(): boolean {
  return (
    typeof window !== "undefined" &&
    "PublicKeyCredential" in window &&
    typeof navigator.credentials?.create === "function" &&
    window.location.hostname === "localhost"
  );
}

// ---------------------------------------------------------------------------------------------
// Google Photos Picker
// ---------------------------------------------------------------------------------------------

const PICKER_HOSTS = new Set(["photos.google.com", "photospicker.google.com"]);
const MAX_PICKER_URI_LEN = 2048;
const PICKER_SESSION_ID = /^[A-Za-z0-9_-]{1,128}$/;

/**
 * Same rule as the daemon's `valid_picker_uri`: `https://` on a Google Photos picker host, no
 * port or user info, nothing a URL parser would quietly trim. Checked again here because this is
 * the one link the page opens in a new tab.
 */
export function isAllowedPickerUri(raw: unknown): raw is string {
  if (typeof raw !== "string" || raw.length > MAX_PICKER_URI_LEN) return false;
  if (/[\s\u0000-\u001f\u007f-\u009f]/.test(raw)) return false;
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return false;
  }
  return (
    url.protocol === "https:" &&
    url.port === "" &&
    url.username === "" &&
    url.password === "" &&
    PICKER_HOSTS.has(url.hostname)
  );
}

export interface PhotosSession {
  session_id: string;
  picker_uri: string;
}

export type PhotosImport =
  | { status: "pending" }
  | { status: "imported"; imported: number; duplicates: number; errors: number };

// ---------------------------------------------------------------------------------------------
// Panic forget, devices, passkeys
// ---------------------------------------------------------------------------------------------

export type ForgetWindow = "15m" | "1h";
export const FORGET_WINDOWS: readonly ForgetWindow[] = ["15m", "1h"];

export interface ForgetResult {
  window: ForgetWindow;
  since: string;
  deleted: Record<string, number>;
  total: number;
}

export type DeviceRole = "companion" | "voice_satellite";
export const DEVICE_ROLES: readonly DeviceRole[] = ["companion", "voice_satellite"];

export interface DevicePatch {
  name?: string;
  role?: DeviceRole;
  platform?: string;
}

export interface PasskeyInfo {
  id: string;
  label: string;
  created_at: string;
  last_used_at: string | null;
}

interface Ceremony<T> {
  challenge_id: string;
  options: T;
}

/** The request body for `PATCH /devices/:id`: only the fields given, at least one. */
export function devicePatchBody(patch: DevicePatch): DevicePatch {
  const body: DevicePatch = {};
  if (patch.name !== undefined) {
    const name = patch.name.trim();
    if (!name) throw new Error("A device name cannot be empty.");
    body.name = name;
  }
  if (patch.role !== undefined) {
    if (!DEVICE_ROLES.includes(patch.role)) throw new Error("Unknown device role.");
    body.role = patch.role;
  }
  if (patch.platform !== undefined) body.platform = patch.platform;
  if (Object.keys(body).length === 0) throw new Error("Nothing to change.");
  return body;
}

const seg = encodeURIComponent;

/**
 * The helpers over two calls: `call` for authorized requests (loopback session or E2EE relay),
 * `ownPage` for the passkey sign-in, which runs without a session on the lock screen.
 */
export function createHardeningApi(call: JsonCall, ownPage: JsonCall = call) {
  return {
    startGooglePhotosSession: async (slug: string): Promise<PhotosSession> => {
      const session = await call<PhotosSession>(
        "POST",
        `/connectors/google/${seg(slug)}/photos/session`,
      );
      if (!PICKER_SESSION_ID.test(session.session_id) || !isAllowedPickerUri(session.picker_uri)) {
        throw new Error("Google Photos answered with a link this page will not open.");
      }
      return { session_id: session.session_id, picker_uri: session.picker_uri };
    },
    importGooglePhotosSession: (slug: string, sessionId: string): Promise<PhotosImport> => {
      if (!PICKER_SESSION_ID.test(sessionId)) {
        return Promise.reject(new Error("The Google Photos session id is not valid."));
      }
      return call<PhotosImport>(
        "POST",
        `/connectors/google/${seg(slug)}/photos/session/${sessionId}/import`,
      );
    },
    forgetRecent: (window: ForgetWindow): Promise<ForgetResult> => {
      if (!FORGET_WINDOWS.includes(window)) {
        return Promise.reject(new Error("Only 15m or 1h can be forgotten."));
      }
      return call<ForgetResult>("POST", "/privacy/forget-recent", { window }).then((result) => {
        // Only once the daemon forgot: the phone then wipes the same window of what it still holds.
        emitPrivacyEvent({ type: "forget_recent", windowMs: FORGET_WINDOW_MS[window] });
        return result;
      });
    },
    patchDevice: async (id: string, patch: DevicePatch): Promise<Device> =>
      call<Device>("PATCH", `/devices/${seg(id)}`, devicePatchBody(patch)),
    listPasskeys: async () =>
      (await call<{ passkeys: PasskeyInfo[] }>("GET", "/auth/passkeys")).passkeys,
    startPasskeyRegister: (label: string) =>
      call<Ceremony<CreationOptionsJson>>("POST", "/auth/passkey/register/start", {
        label: label.trim(),
      }),
    finishPasskeyRegister: (challengeId: string, credential: ReturnType<typeof attestationToJson>) =>
      call<PasskeyInfo>("POST", "/auth/passkey/register/finish", {
        challenge_id: challengeId,
        credential,
      }),
    deletePasskey: (id: string) =>
      call<{ deleted: boolean }>("DELETE", `/auth/passkey/${seg(id)}`),
    startPasskeyLogin: () =>
      ownPage<Ceremony<RequestOptionsJson>>("POST", "/auth/passkey/login/start"),
    finishPasskeyLogin: (challengeId: string, credential: ReturnType<typeof assertionToJson>) =>
      ownPage<unknown>("POST", "/auth/passkey/login/finish", {
        challenge_id: challengeId,
        credential,
      }),
  };
}

export type HardeningApi = ReturnType<typeof createHardeningApi>;

/** Runs the WebAuthn registration ceremony and stores the new passkey on the daemon. */
export async function registerPasskey(
  client: HardeningApi,
  label: string,
  credentials: CredentialsContainer = navigator.credentials,
): Promise<PasskeyInfo> {
  const { challenge_id, options } = await client.startPasskeyRegister(label);
  const credential = await credentials.create(creationOptionsFromJson(options));
  if (!credential) throw new Error("No passkey was created.");
  return client.finishPasskeyRegister(
    challenge_id,
    attestationToJson(credential as unknown as AttestationLike),
  );
}

/** Runs the WebAuthn sign-in ceremony; on success the daemon has set the session cookie. */
export async function loginWithPasskey(
  client: HardeningApi,
  credentials: CredentialsContainer = navigator.credentials,
): Promise<void> {
  const { challenge_id, options } = await client.startPasskeyLogin();
  const credential = await credentials.get(requestOptionsFromJson(options));
  if (!credential) throw new Error("No passkey was chosen.");
  await client.finishPasskeyLogin(
    challenge_id,
    assertionToJson(credential as unknown as AssertionLike),
  );
}
