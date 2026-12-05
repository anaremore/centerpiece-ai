/**
 * The paired device's identity in the iOS Keychain / Android Keystore, behind `#10a`'s
 * `DeviceKeyStore` so the relay transport does not change.
 *
 * Fail closed: if the native store is missing, throws, or hands back anything but exactly the
 * envelope written here, `load` throws `KeyStoreError` (`unavailable` or `corrupt`). There is no
 * fallback of any kind: never `localStorage`, `sessionStorage`, IndexedDB or Capacitor
 * `Preferences` (plaintext). Errors never carry the native error's text or any stored bytes.
 */

import {
  type DeviceKeyStore,
  KeyStoreError,
  type StoredPairing,
} from "../../web/src/relay/keyStore.ts";
import { isValidRelayUrl } from "../../web/src/relay/relayUrl.ts";

/**
 * Readable after the first unlock since boot, never leaves this device: iOS
 * `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` (excluded from iCloud Keychain and from
 * backups); Android: AES-256-GCM under a non-exportable Android Keystore key, ciphertext in a private
 * `SharedPreferences` file excluded from backup and device transfer (`native/`). Background sync can
 * read it without a prompt; the UI is gated by `BiometricGate`.
 */
export const SECURE_STORAGE_OPTIONS = {
  accessibility: "after_first_unlock_this_device_only",
  syncable: false,
} as const;

export interface SecureStorageOptions {
  readonly accessibility: "after_first_unlock_this_device_only";
  readonly syncable: false;
}

/** What the native Keychain/Keystore shim must offer. Values are ASCII strings. */
export interface NativeSecureStoragePlugin {
  /** Whether the hardware-backed store is usable on this device right now. */
  isAvailable(): Promise<{ available: boolean }>;
  /** `value: null` if nothing is stored under the key. */
  get(options: { key: string } & SecureStorageOptions): Promise<{ value: string | null }>;
  set(options: { key: string; value: string } & SecureStorageOptions): Promise<void>;
  remove(options: { key: string } & SecureStorageOptions): Promise<void>;
}

/** Envelope version (byte 0). */
export const ENVELOPE_VERSION = 1;
/** `PairedDevice.exportRecord()`: `version(1)=1 || identity seed(32) || daemon_pk(32) || routing secret(32)`. */
export const DEVICE_RECORD_LENGTH = 97;
const DEVICE_RECORD_VERSION = 1;
/** Fixed bytes around the URL: version(1) + URL length(2) + paired at(8) + record(97). */
const FIXED = 1 + 2 + 8 + DEVICE_RECORD_LENGTH;
/** Generous for `wss://host:port/path`, small enough to bound what is decoded. */
const MAX_URL_LENGTH = 2048;
const MAX_ENCODED_LENGTH = Math.ceil(((FIXED + MAX_URL_LENGTH) * 4) / 3);
const BASE64URL = /^[A-Za-z0-9_-]+$/;
const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

export const DEFAULT_KEY = "device_pairing.v1";

/** Unpadded base64url. */
export function encodeBase64Url(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i]!;
    const b1 = bytes[i + 1];
    const b2 = bytes[i + 2];
    out += ALPHABET[b0 >> 2]!;
    out += ALPHABET[((b0 & 3) << 4) | ((b1 ?? 0) >> 4)]!;
    if (b1 !== undefined) out += ALPHABET[((b1 & 15) << 2) | ((b2 ?? 0) >> 6)]!;
    if (b2 !== undefined) out += ALPHABET[b2 & 63]!;
  }
  return out;
}

/** Strict unpadded base64url: `null` for any other alphabet, padding, a bad length or non-zero spare bits. */
export function decodeBase64Url(text: string): Uint8Array | null {
  if (!BASE64URL.test(text) || text.length % 4 === 1) return null;
  const out = new Uint8Array(Math.floor((text.length * 3) / 4));
  let buffer = 0;
  let bits = 0;
  let o = 0;
  for (let i = 0; i < text.length; i++) {
    buffer = (buffer << 6) | ALPHABET.indexOf(text[i]!);
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out[o++] = (buffer >> bits) & 0xff;
    }
  }
  // Canonical only: the bits left over must be zero, so each value has exactly one encoding.
  if ((buffer & ((1 << bits) - 1)) !== 0) {
    out.fill(0);
    return null;
  }
  return out;
}

function validPairedAt(value: number): boolean {
  return Number.isFinite(value) && value > 0 && Number.isInteger(value);
}

/** `version(1) || url length(2, BE) || relay URL (ASCII) || paired at (f64 BE) || record(97)`. */
export function encodeEnvelope(pairing: StoredPairing): string {
  if (!isValidRelayUrl(pairing.relayUrl) || pairing.relayUrl.length > MAX_URL_LENGTH) {
    throw new RangeError("relay URL");
  }
  if (!validPairedAt(pairing.pairedAt)) throw new RangeError("paired at");
  if (pairing.record.length !== DEVICE_RECORD_LENGTH || pairing.record[0] !== DEVICE_RECORD_VERSION) {
    throw new RangeError("device record");
  }
  // A valid relay URL is ASCII, so one byte per character.
  const urlLength = pairing.relayUrl.length;
  const bytes = new Uint8Array(FIXED + urlLength);
  try {
    const view = new DataView(bytes.buffer);
    bytes[0] = ENVELOPE_VERSION;
    view.setUint16(1, urlLength);
    for (let i = 0; i < urlLength; i++) bytes[3 + i] = pairing.relayUrl.charCodeAt(i);
    view.setFloat64(3 + urlLength, pairing.pairedAt);
    bytes.set(pairing.record, 11 + urlLength);
    return encodeBase64Url(bytes);
  } finally {
    bytes.fill(0);
  }
}

/** The pairing, or `null` if the text is anything but an envelope `encodeEnvelope` could write. */
export function decodeEnvelope(text: string): StoredPairing | null {
  if (text.length > MAX_ENCODED_LENGTH) return null;
  const bytes = decodeBase64Url(text);
  if (!bytes) return null;
  try {
    if (bytes.length < FIXED + 1 || bytes[0] !== ENVELOPE_VERSION) return null;
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const urlLength = view.getUint16(1);
    // Exact length: no trailing bytes, and the record is exactly 97 bytes.
    if (urlLength === 0 || urlLength > MAX_URL_LENGTH || bytes.length !== FIXED + urlLength) return null;
    let relayUrl = "";
    for (let i = 0; i < urlLength; i++) {
      const byte = bytes[3 + i]!;
      if (byte < 0x21 || byte > 0x7e) return null;
      relayUrl += String.fromCharCode(byte);
    }
    if (!isValidRelayUrl(relayUrl)) return null;
    const pairedAt = view.getFloat64(3 + urlLength);
    if (!validPairedAt(pairedAt)) return null;
    const record = bytes.slice(11 + urlLength);
    if (record[0] !== DEVICE_RECORD_VERSION) {
      record.fill(0);
      return null;
    }
    return { relayUrl, pairedAt, record };
  } finally {
    bytes.fill(0);
  }
}

/** `DeviceKeyStore` over the native Keychain/Keystore. */
export class CapacitorSecureKeyStore implements DeviceKeyStore {
  readonly #plugin: NativeSecureStoragePlugin;
  readonly #key: string;

  constructor(options: { plugin: NativeSecureStoragePlugin; key?: string }) {
    this.#plugin = options.plugin;
    this.#key = options.key ?? DEFAULT_KEY;
  }

  async #ensureAvailable(): Promise<void> {
    let available: unknown;
    try {
      available = (await this.#plugin.isAvailable())?.available;
    } catch {
      throw new KeyStoreError("unavailable");
    }
    if (available !== true) throw new KeyStoreError("unavailable");
  }

  async load(): Promise<StoredPairing | null> {
    await this.#ensureAvailable();
    let result: unknown;
    try {
      result = await this.#plugin.get({ key: this.#key, ...SECURE_STORAGE_OPTIONS });
    } catch {
      throw new KeyStoreError("unavailable");
    }
    if (typeof result !== "object" || result === null || !("value" in result)) {
      throw new KeyStoreError("corrupt");
    }
    const value = (result as { value: unknown }).value;
    if (value === null) return null;
    if (typeof value !== "string") throw new KeyStoreError("corrupt");
    const pairing = decodeEnvelope(value);
    if (!pairing) throw new KeyStoreError("corrupt");
    return pairing;
  }

  async save(pairing: StoredPairing): Promise<void> {
    // Checked before anything native is touched.
    const value = encodeEnvelope(pairing);
    await this.#ensureAvailable();
    try {
      await this.#plugin.set({ key: this.#key, value, ...SECURE_STORAGE_OPTIONS });
    } catch {
      throw new KeyStoreError("unavailable");
    }
  }

  async clear(): Promise<void> {
    try {
      await this.#plugin.remove({ key: this.#key, ...SECURE_STORAGE_OPTIONS });
    } catch {
      throw new KeyStoreError("unavailable");
    }
  }
}
