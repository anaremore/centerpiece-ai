/**
 * The paired device's live state: the key store, the WASM device and the relay transport. Loaded
 * only on the remote web app.
 */

import { setApiTransport } from "../api";
import { relayApiTransport } from "./apiAdapter.ts";
import { browserSocketFactory, type Paired, reconnector } from "./connector.ts";
import { type PairedDevice, loadE2ee, release } from "./e2ee.ts";
import {
  type DeviceKeyStore,
  KeyStoreError,
  WebCryptoIndexedDbKeyStore,
  chooseDeviceKeyStore,
  indexedDbBackend,
} from "./keyStore.ts";
import { setRemoteState } from "./remote.ts";
import { isNativeShell, registeredDeviceKeyStore } from "./runtime.ts";
import { type Connection, RelayRpcTransport } from "./transport.ts";

let browserStore: DeviceKeyStore | null = null;

/**
 * The mobile shell's Keychain/Keystore store if it registered one. In a native shell without one,
 * a store that always fails: never IndexedDB or web storage. In a browser, IndexedDB database named
 * after the brand's slug, never a hardcoded name.
 */
export function keyStore(): DeviceKeyStore {
  return chooseDeviceKeyStore({
    registered: registeredDeviceKeyStore(),
    nativeShell: isNativeShell(window),
    browser: () =>
      (browserStore ??= new WebCryptoIndexedDbKeyStore({
        backend: indexedDbBackend(`${import.meta.env.VITE_SLUG}-device`),
      })),
  });
}

let active: { device: PairedDevice; rpc: RelayRpcTransport } | null = null;

function stop() {
  if (!active) return;
  active.rpc.close();
  release(active.device);
  active = null;
}

function activate(device: PairedDevice, relayUrl: string, initial?: Connection) {
  stop();
  const rpc = new RelayRpcTransport({
    connect: reconnector({ relayUrl, device, sockets: browserSocketFactory }),
    onRejected: () => setRemoteState({ mode: "rejected" }),
    initial,
  });
  active = { device, rpc };
  setApiTransport(relayApiTransport(rpc));
  setRemoteState({ mode: "remote" });
}

/** Restores the stored pairing, or asks for one. */
export async function resume() {
  try {
    const stored = await keyStore().load();
    if (!stored) {
      history.replaceState(null, "", "/pair");
      setRemoteState({ mode: "pair" });
      return;
    }
    const e2ee = await loadE2ee();
    let device: PairedDevice;
    try {
      device = e2ee.importDevice(stored.record);
    } finally {
      stored.record.fill(0);
    }
    activate(device, stored.relayUrl);
  } catch (error) {
    const problem =
      error instanceof KeyStoreError || error instanceof Error
        ? error.message
        : "The stored pairing could not be used.";
    history.replaceState(null, "", "/pair");
    setRemoteState({ mode: "pair", problem });
  }
}

/** Stores a fresh pairing and goes on using the session it was made on. */
export async function completePairing(paired: Paired) {
  const record = paired.device.exportRecord();
  try {
    // Replaces any earlier pairing (and its wrapping key) so nothing of it is left behind.
    await keyStore().clear();
    await keyStore().save({ relayUrl: paired.relayUrl, record, pairedAt: Date.now() });
  } catch (error) {
    release(paired.connection.session);
    paired.connection.socket.close();
    release(paired.device);
    throw error;
  } finally {
    record.fill(0);
  }
  history.replaceState(null, "", "/");
  activate(paired.device, paired.relayUrl, paired.connection);
}

/** Lets the transport connect again after a rejection. */
export function retry() {
  active?.rpc.retry();
  setRemoteState({ mode: "remote" });
}

/** Forgets the pairing on this device. The daemon keeps listing it until it is revoked there. */
export async function forget() {
  stop();
  await keyStore().clear();
  history.replaceState(null, "", "/pair");
  setRemoteState({ mode: "pair" });
}
