/**
 * The paired device's live state: the key store, the WASM device and the relay transport. Loaded
 * only on the remote web app.
 */

import { setApiTransport } from "../api";
import { relayApiTransport } from "./apiAdapter.ts";
import { browserSocketFactory, type Paired, reconnector } from "./connector.ts";
import { dualPathConnector, isLanHub, type LanHub, lanConnector, parseLanInfo } from "./dualPathConnector.ts";
import { type PairedDevice, loadE2ee, release } from "./e2ee.ts";
import {
  type DeviceKeyStore,
  KeyStoreError,
  WebCryptoIndexedDbKeyStore,
  deviceKeyStoreFor,
  indexedDbBackend,
} from "./keyStore.ts";
import { clearPairing } from "./privacyEvents.ts";
import { setRemoteState } from "./remote.ts";
import { registeredLanTransport } from "./runtime.ts";
import { type Connection, RelayRpcTransport } from "./transport.ts";
import { setTransportPath } from "./transportPath.ts";

let browserStore: DeviceKeyStore | null = null;

/**
 * The mobile shell's Keychain/Keystore store if it registered one. In a native shell without one,
 * a store that always fails: never IndexedDB or web storage. In a browser, IndexedDB database named
 * after the brand's slug, never a hardcoded name.
 */
export function keyStore(): DeviceKeyStore {
  return deviceKeyStoreFor(
    window,
    () =>
      (browserStore ??= new WebCryptoIndexedDbKeyStore({
        backend: indexedDbBackend(`${import.meta.env.VITE_SLUG}-device`),
      })),
  );
}

let active: { device: PairedDevice; rpc: RelayRpcTransport } | null = null;

/** Issue #86: the daemon's LAN pin, learned inside an E2EE session. Not secret (the beacon shows it). */
const LAN_HUB_KEY = `${import.meta.env.VITE_SLUG}-lan-hub.v1`;

function storedLanHub(): LanHub | null {
  try {
    const raw = localStorage.getItem(LAN_HUB_KEY);
    const hub: unknown = raw ? JSON.parse(raw) : null;
    return isLanHub(hub) ? hub : null;
  } catch {
    return null;
  }
}

function storeLanHub(hub: LanHub | null) {
  try {
    if (hub) localStorage.setItem(LAN_HUB_KEY, JSON.stringify({ hubId: hub.hubId, service: hub.service }));
    else localStorage.removeItem(LAN_HUB_KEY);
  } catch {
    // Without storage the device simply stays on the relay.
  }
}

/** Asks the daemon, inside the E2EE session, for its LAN pin so the next connection can go direct. */
async function learnLanHub(rpc: RelayRpcTransport) {
  try {
    const response = await rpc.request({ method: "GET", path: "/api/v1/devices/lan" });
    if (response.status !== 200) {
      await response.body.cancel();
      return;
    }
    const hub = parseLanInfo(await new Response(response.body).json());
    if (active?.rpc === rpc) storeLanHub(hub);
  } catch {
    // An older daemon, or no connection yet: the relay keeps working.
  }
}

function stop() {
  if (!active) return;
  active.rpc.close();
  release(active.device);
  active = null;
  setTransportPath(null);
}

function activate(device: PairedDevice, relayUrl: string, initial?: Connection) {
  stop();
  const lan = registeredLanTransport();
  const relay = reconnector({ relayUrl, device, sockets: browserSocketFactory });
  // Issue #86: on the phone, the LAN gets a 200 ms head start and the relay follows in parallel.
  const connect = dualPathConnector({
    relay,
    lan: lan ? lanConnector({ device, lan, hub: storedLanHub }) : null,
    onPath: setTransportPath,
  });
  const rpc = new RelayRpcTransport({
    connect,
    onRejected: () => setRemoteState({ mode: "rejected" }),
    initial,
  });
  active = { device, rpc };
  // A pairing's own connection always came through the relay.
  if (initial) setTransportPath("relay");
  setApiTransport(relayApiTransport(rpc));
  setRemoteState({ mode: "remote" });
  if (lan) void learnLanHub(rpc);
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
  // A hub learned for an earlier pairing is another daemon's (or a stale) pin: forget it.
  storeLanHub(null);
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
  storeLanHub(null);
  // The phone companion listens: it wipes its outbox, sync state and outbox key too.
  await clearPairing(() => keyStore().clear());
  history.replaceState(null, "", "/pair");
  setRemoteState({ mode: "pair" });
}
