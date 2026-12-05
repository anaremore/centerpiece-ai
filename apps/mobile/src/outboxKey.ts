/**
 * The outbox key: 32 random bytes kept in the iOS Keychain / Android Keystore-backed
 * `DeviceSecureStorage` under `OUTBOX_KEY_NAME`, with the same invariants as the device pairing
 * (`after_first_unlock_this_device_only`, never synced, never backed up). WebCrypto only ever holds
 * it as a non-extractable AES-GCM-256 `CryptoKey`; the raw byte buffers are zeroed at once.
 *
 * Deleting it (`deleteOutboxKey`, on unpair) is cryptographic erasure: whatever outbox or health
 * state ciphertext is left on disk can no longer be opened.
 *
 * Fails closed: a missing plugin, `isAvailable` other than `true`, or a throwing read/write is
 * `OutboxKeyError("unavailable")`, and nothing is overwritten. A stored value that is not exactly a
 * key written here is replaced by a fresh key (`created: true`): what it protected is unreadable
 * either way, and the caller then clears the stale ciphertext.
 */

import { SECURE_STORAGE_OPTIONS, type NativeSecureStoragePlugin, decodeBase64Url, encodeBase64Url } from "./nativeKeyStore.ts";

/** The Keychain/Keystore item name. On the native allowlist next to `device_pairing.v1`. */
export const OUTBOX_KEY_NAME = "mobile_outbox_key.v1";
const KEY_BYTES = 32;
const PREFIX = "k1.";
/** `k1.` + unpadded base64url of 32 bytes. */
const ENCODED_LENGTH = PREFIX.length + 43;

export class OutboxKeyError extends Error {
  readonly code: "unavailable";

  constructor() {
    super("The outbox key is not available.");
    this.name = "OutboxKeyError";
    this.code = "unavailable";
  }
}

export interface LoadedOutboxKey {
  /** AES-GCM-256, non-extractable, encrypt + decrypt. */
  key: CryptoKey;
  /** `true` when no usable key was stored and this one was just generated and saved. */
  created: boolean;
}

/** The raw key, or `null` for anything `encode` below could not have written. */
function decodeStored(value: string): Uint8Array | null {
  if (value.length !== ENCODED_LENGTH || !value.startsWith(PREFIX)) return null;
  const raw = decodeBase64Url(value.slice(PREFIX.length));
  if (!raw) return null;
  if (raw.length !== KEY_BYTES) {
    raw.fill(0);
    return null;
  }
  return raw;
}

function importKey(raw: Uint8Array<ArrayBuffer>): Promise<CryptoKey> {
  return crypto.subtle.importKey("raw", raw, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}

async function read(plugin: NativeSecureStoragePlugin): Promise<string | null | undefined> {
  let result: unknown;
  try {
    result = await plugin.get({ key: OUTBOX_KEY_NAME, ...SECURE_STORAGE_OPTIONS });
  } catch {
    throw new OutboxKeyError();
  }
  if (typeof result !== "object" || result === null || !("value" in result)) return undefined;
  const value = (result as { value: unknown }).value;
  if (value === null) return null;
  return typeof value === "string" ? value : undefined;
}

/**
 * Loads the outbox key from secure storage, or generates, saves and reads back a new one.
 * `undefined`/malformed values count as absent; a throwing plugin never leads to an overwrite.
 */
export async function loadOrCreateOutboxKey(plugin: NativeSecureStoragePlugin | null): Promise<LoadedOutboxKey> {
  if (!plugin) throw new OutboxKeyError();
  let available: unknown;
  try {
    available = (await plugin.isAvailable())?.available;
  } catch {
    throw new OutboxKeyError();
  }
  if (available !== true) throw new OutboxKeyError();

  const stored = await read(plugin);
  if (typeof stored === "string") {
    const raw = decodeStored(stored);
    if (raw) {
      try {
        return { key: await importKey(raw as Uint8Array<ArrayBuffer>), created: false };
      } finally {
        raw.fill(0);
      }
    }
  }

  const raw = crypto.getRandomValues(new Uint8Array(KEY_BYTES));
  try {
    const value = PREFIX + encodeBase64Url(raw);
    try {
      await plugin.set({ key: OUTBOX_KEY_NAME, value, ...SECURE_STORAGE_OPTIONS });
    } catch {
      throw new OutboxKeyError();
    }
    // A key that would not come back after a restart would make every restart wipe the outbox.
    if ((await read(plugin)) !== value) throw new OutboxKeyError();
    return { key: await importKey(raw), created: true };
  } finally {
    raw.fill(0);
  }
}

/** Removes the outbox key from secure storage (unpairing): cryptographic erasure of what it sealed. */
export async function deleteOutboxKey(plugin: NativeSecureStoragePlugin): Promise<void> {
  try {
    await plugin.remove({ key: OUTBOX_KEY_NAME, ...SECURE_STORAGE_OPTIONS });
  } catch {
    throw new OutboxKeyError();
  }
}
