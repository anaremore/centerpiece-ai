/**
 * Issue #72: this phone's own notification mute. Settings → Notifications writes it; the native
 * shell's `InsightNotifier` (`src/mobile/nativeEntry.ts`) reads it before every notification. A
 * per-device switch, so it lives on the device (same WebView storage), not in the daemon's vault.
 */

export const DEVICE_MUTE_KEY = "cp.notifications_muted";

/** The part of `localStorage` this uses. */
export interface MuteStorage {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
  removeItem(key: string): void;
}

/** Whether this device is muted. Unreadable storage means not muted. */
export function readDeviceMute(storage: MuteStorage | undefined): boolean {
  try {
    return storage?.getItem(DEVICE_MUTE_KEY) === "1";
  } catch {
    return false;
  }
}

/** Saves the mute; `false` when the storage refused it. */
export function writeDeviceMute(storage: MuteStorage | undefined, muted: boolean): boolean {
  if (!storage) return false;
  try {
    if (muted) storage.setItem(DEVICE_MUTE_KEY, "1");
    else storage.removeItem(DEVICE_MUTE_KEY);
    return true;
  } catch {
    return false;
  }
}
