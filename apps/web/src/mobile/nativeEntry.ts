/**
 * The iOS/Android entry, loaded by `boot.ts` with a dynamic `import()` only when Capacitor's native
 * bridge says this is the app. Nothing here is in the web, PWA or desktop bundle.
 *
 * `startMobileCompanion` (`apps/mobile/src/bootstrap.ts`) fixes the order: Keychain/Keystore key
 * store registered (`setDeviceKeyStore`) → encrypted outbox, persisted in IndexedDB as ciphertext
 * and wiped on privacy events → `render` (the web app). Then:
 * - the lock overlay covers the app whenever the `BiometricGate` is locked;
 * - background sync (health incl. Health Connect weight and meals, shares, notifications → outbox →
 *   relay) runs on foreground, on reconnect and when the relay session starts, never through the gate;
 * - Issue #75: Settings → Devices gets a Health Connect card (connect, sync now) on Android;
 * - Android's system Back closes a sheet, leaves a chat for the list, and at the list leaves the app;
 * - Issue #69: new Pulse insights raise a metadata-only local notification while the app is in the
 *   background (count and urgency, never an insight's text or domain); a tap opens `/pulse`.
 *   Issue #72: only once an insight's `notify_at` has passed, and never while this phone is muted.
 */

import { createElement } from "react";
import { createRoot } from "react-dom/client";
import { startMobileCompanion } from "../../../mobile/src/bootstrap.ts";
import {
  capacitorNotificationSink,
  InsightNotifier,
  type WebNotificationApi,
  webNotificationSink,
  wireInsightNotifications,
} from "../../../mobile/src/insightNotifier.ts";
import type { CapacitorBridge } from "../../../mobile/src/runtime.ts";
import { activeApiTransport, api } from "../api";
import { readDeviceMute, writeDeviceMute } from "../lib/deviceMute.ts";
import { privacyEvents } from "../relay/privacyEvents.ts";
import { remoteState, subscribeRemote } from "../relay/remote.ts";
import { setDeviceKeyStore, setLanTransport, setPairingQrScanner } from "../relay/runtime.ts";
import { summarizeSync } from "../views/healthConnectModel.ts";
import { setHealthConnectPanel } from "./healthConnectPanel.ts";
import { openIdbStorage } from "./idbStorage.ts";
import { capacitorLifecycle, wireBackButton, wireBackgroundSync } from "./lifecycle.ts";
import { LockScreen } from "./LockScreen";
import { transportAudioUploader, transportOutboxSender, type TransportSource } from "./outboxSender.ts";

/** The relay session's transport once paired and connected; `null` before (nothing to send on). */
const relayTransport: TransportSource = () => (remoteState().mode === "remote" ? activeApiTransport() : null);

const isOnline = () => relayTransport() !== null && navigator.onLine !== false;

export async function bootMobileCompanion(options: { render: () => void }) {
  const bridge = (window as unknown as { Capacitor: CapacitorBridge }).Capacitor;
  const lifecycle = capacitorLifecycle(bridge.Plugins, document);
  // From `brand.toml` through `vite.config.ts`; never a literal name.
  const brand = { display_name: import.meta.env.VITE_APP_NAME, bundle_id: import.meta.env.VITE_BUNDLE_ID };

  const companion = await startMobileCompanion({
    bridge,
    lifecycle,
    register: setDeviceKeyStore,
    // Only with the native CameraX/AVFoundation scanner plugin: Pair then offers "Scan QR code".
    registerQrScanner: setPairingQrScanner,
    // Issue #86: only with the native LAN plugin; the phone then goes direct at home.
    registerLanTransport: setLanTransport,
    brand,
    privacyEvents,
    // Ciphertext only; without IndexedDB the outbox stays in memory for this run.
    persistentStorage: openIdbStorage(`${import.meta.env.VITE_SLUG}-mobile-outbox`) ?? undefined,
    voice: { upload: transportAudioUploader(relayTransport), isOnline },
    startWebApp: options.render,
  });

  const gate = companion.runtime.gate;
  if (gate) {
    const host = document.createElement("div");
    document.body.append(host);
    createRoot(host).render(
      createElement(LockScreen, {
        gate,
        appName: brand.display_name,
        appRoot: document.getElementById("root"),
        lifecycle,
      }),
    );
    // Taps and keys keep an unlocked app open past the idle timeout; capture phase runs before child handlers.
    const active = () => gate.noteActivity();
    document.addEventListener("pointerdown", active, { capture: true, passive: true });
    document.addEventListener("keydown", active, { capture: true });
  }

  wireBackButton(bridge.Plugins, {
    locked: () => Boolean(gate && !gate.isUnlocked()),
    openDialog: () => {
      const open = document.querySelectorAll<HTMLDialogElement>("dialog[open]");
      return open.length > 0 ? open[open.length - 1]! : null;
    },
    pathname: () => location.pathname,
    back: () => history.back(),
    // The shell follows the address on `popstate`, as for the browser's own Back.
    toChatList: () => {
      history.replaceState(null, "", "/chat");
      dispatchEvent(new PopStateEvent("popstate"));
    },
  });

  // Issue #69: a tapped notification shows Pulse; the shell follows the address on `popstate`.
  const openRoute = (route: string) => {
    history.pushState(null, "", route);
    dispatchEvent(new PopStateEvent("popstate"));
  };
  const webNotifications = (globalThis as { Notification?: WebNotificationApi }).Notification;
  const insightSink =
    capacitorNotificationSink(bridge.Plugins, openRoute) ?? webNotificationSink(webNotifications, openRoute);
  const insightNotifier = new InsightNotifier({
    sink: insightSink,
    appName: brand.display_name,
    // Issue #72: Settings → Notifications → "Mute on this device".
    isMuted: () => readDeviceMute(globalThis.localStorage),
  });
  privacyEvents.subscribe((event) => {
    if (event.type === "unpair") {
      insightNotifier.clear();
      writeDeviceMute(globalThis.localStorage, false);
      void insightSink?.clearDelivered?.();
    }
  });
  wireInsightNotifications({
    lifecycle,
    onReadyChange: subscribeRemote,
    ready: () => relayTransport() !== null,
    fetchInsights: async () => (await api.pulse()).insights,
    notifier: insightNotifier,
  });

  const send = transportOutboxSender(relayTransport);
  // Issue #75: Settings → Devices shows Health Connect only when the Android shim is installed.
  // Connecting is a foreground tap (the app is unlocked to reach Settings); reading stays in the
  // background lane below, which never asks the gate.
  if (companion.healthConnect) {
    const control = companion.healthConnect;
    setHealthConnectPanel({
      status: () => control.status(),
      connect: () => control.connect(),
      syncNow: async () => summarizeSync(await companion.syncInBackground(send)),
      setBackgroundSync: (enabled) => control.setBackgroundSync(enabled),
    });
  }
  wireBackgroundSync({
    lifecycle,
    online: window,
    onReadyChange: subscribeRemote,
    ready: () => relayTransport() !== null,
    sync: () => companion.syncInBackground(send),
  });
  return companion;
}
