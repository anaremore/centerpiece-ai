# mobile

Capacitor shell around the web app's production build (`../web/dist`), plus the native Swift and
Kotlin plugin shims it needs. Every name (bundle id, app name, App Group, Keychain service, AAD) comes
from `brand.toml` via `brand.generated.json` or is read at run time (`Bundle.main.bundleIdentifier`,
`context.packageName`); no source file here names the product. Architecture: `docs/ARCHITECTURE.md` §3.4.

| Path | What |
|---|---|
| `src/runtime.ts` | `installMobileRuntime`: finds the native plugins, registers the Keychain/Keystore `DeviceKeyStore`. |
| `src/bootstrap.ts` | `startMobileCompanion`: key store → encrypted outbox + privacy wipes → web app; background sync (health, shares, notifications → outbox → drain) kept apart from the `BiometricGate`. |
| `src/nativeKeyStore.ts`, `src/biometricGate.ts`, `src/qrScanner.ts` | TypeScript side of the three security plugins. |
| `src/outboxKey.ts` | `loadOrCreateOutboxKey` / `deleteOutboxKey`: the outbox key (`mobile_outbox_key.v1`) in `DeviceSecureStorage`, imported as a non-extractable AES-GCM-256 `CryptoKey`; deleted on unpair. |
| `native/ios/Plugins/*.swift` | `DeviceSecureStorage` (Keychain), `DeviceBiometric` (LAContext), `PairingQrScanner` (AVFoundation, QR only), `HealthKitBridge` (read-only), `ShareBridge` + `ShareInbox` (App Group handoff), `CompanionBridgeViewController` (registration). |
| `native/android/java/companion/shims/*.kt` | `DeviceSecureStorage` (Keystore AES-256-GCM), `DeviceBiometric` (BiometricPrompt), `PairingQrScanner` (CameraX + ML Kit, QR only), `HealthConnectBridge` (read-only), `NotificationIngest` (+ `NotificationIngestService`), `ShareBridge` (`ShareIntentHandler`). |
| `native/android/res/xml/` | `backup_rules.xml`, `data_extraction_rules.xml`: key file, outbox and WebView storage never backed up or transferred. |

## Checks (any OS)

```sh
npm install && npx tsc --noEmit && npm test
```

`npm test` regenerates `brand.generated.json` and runs the unit tests and `src/nativeAudit.test.ts`,
a static audit of the native sources (no brand strings, no logging calls, fixed error codes,
Keychain `AfterFirstUnlockThisDeviceOnly` + not synchronizable, Keystore AES-GCM and no
`EncryptedSharedPreferences`, backup exclusions, QR-only scanners, default-deny notifications).
It does **not** compile Swift or Kotlin; that needs Xcode / Android Studio.

## Adding the native projects

The generated `ios/` and `android/` projects are not committed. On a Mac (iOS) or any machine with
Android Studio:

```sh
cd apps/web && npm run build          # the bundle the shell serves
cd ../mobile && npm install
npm run sync-brand
npx cap add ios && npx cap add android
npm run cap:sync
```

### iOS (Xcode)

1. Add every file in `native/ios/Plugins/` to the `App` target (drag in, "Create groups", **not**
   "Copy items" if you want them to stay linked to the repo).
2. In `Main.storyboard`, set the bridge view controller's custom class to
   `CompanionBridgeViewController` (it registers the plugins in `capacitorDidLoad`).
3. Deployment target **iOS 16 or later**: the HealthKit shim uses the iOS 16 sleep stages
   (`asleepCore`/`asleepDeep`/`asleepREM`, `asleepUnspecified`) and `HKWorkout.statistics(for:)`.
4. Capabilities: **HealthKit** (read only) and **App Groups** with `group.<bundle id>`.
5. `Info.plist`: `NSFaceIDUsageDescription`, `NSCameraUsageDescription`,
   `NSMicrophoneUsageDescription` (tap-to-speak in Chat), `NSHealthShareUsageDescription`
   (texts from your brand; no write usage key is needed).
6. Share Extension: add a Share Extension target, give it the same App Group, add
   `ShareExtensionBridge.swift` to it too and call `ShareInbox.write(url:title:text:)` from its
   view controller, then complete the request.
7. Build and run on a device (Keychain data protection and Face ID need real hardware).

### Android (Android Studio)

1. Copy or symlink `native/android/java/companion/shims/` into `android/app/src/main/java/companion/shims/`
   and `native/android/res/xml/*.xml` into `android/app/src/main/res/xml/`.
2. `android/app/build.gradle` dependencies: `androidx.biometric:biometric`,
   `androidx.camera:camera-camera2`, `camera-lifecycle`, `camera-view`,
   `com.google.mlkit:barcode-scanning`, `androidx.health.connect:connect-client`,
   `org.jetbrains.kotlinx:kotlinx-coroutines-android`; enable Kotlin. `minSdk` 28 or higher.
3. Register the plugins in the generated `MainActivity`, **before** `super.onCreate`:
   ```kotlin
   registerPlugin(companion.shims.DeviceSecureStoragePlugin::class.java)
   registerPlugin(companion.shims.DeviceBiometricPlugin::class.java)
   registerPlugin(companion.shims.PairingQrScannerPlugin::class.java)
   registerPlugin(companion.shims.HealthConnectBridgePlugin::class.java)
   registerPlugin(companion.shims.NotificationIngestPlugin::class.java)
   registerPlugin(companion.shims.ShareIntentHandler::class.java)
   ```
   `MainActivity` must extend `BridgeActivity` (a `FragmentActivity`, which `BiometricPrompt` needs).
4. `AndroidManifest.xml`:
   ```xml
   <application
       android:fullBackupContent="@xml/backup_rules"
       android:dataExtractionRules="@xml/data_extraction_rules" ...>
     <activity android:name="companion.shims.PairingQrScannerActivity" android:exported="false" />
     <service android:name="companion.shims.NotificationIngestService"
         android:exported="true"
         android:permission="android.permission.BIND_NOTIFICATION_LISTENER_SERVICE">
       <intent-filter><action android:name="android.service.notification.NotificationListenerService" /></intent-filter>
     </service>
   </application>
   <uses-permission android:name="android.permission.CAMERA" />
   <!-- Tap-to-speak in Chat: Capacitor's WebChromeClient asks for both at runtime and denies the
        WebView's mic if either is missing from the manifest. -->
   <uses-permission android:name="android.permission.RECORD_AUDIO" />
   <uses-permission android:name="android.permission.MODIFY_AUDIO_SETTINGS" />
   <uses-permission android:name="android.permission.USE_BIOMETRIC" />
   <uses-permission android:name="android.health.permission.READ_STEPS" />
   <uses-permission android:name="android.health.permission.READ_SLEEP" />
   <uses-permission android:name="android.health.permission.READ_RESTING_HEART_RATE" />
   <uses-permission android:name="android.health.permission.READ_EXERCISE" />
   ```
   and, on the main activity, an `ACTION_SEND` / `text/plain` intent filter for shares.
5. Notification access and Health Connect read permissions are granted by the user in system
   settings; the shims only read what is already granted, and the notification allowlist starts empty.

## Entry point

Nothing to wire by hand: the web app boots the companion itself. `apps/web/src/main.tsx` calls
`boot()` (`apps/web/src/boot.ts`), which, only when `window.Capacitor.isNativePlatform()` is `true`,
loads `apps/web/src/mobile/nativeEntry.ts` with a dynamic `import()` (its own chunk; the web, PWA and
desktop bundles never load it) and runs `bootMobileCompanion`. That calls `startMobileCompanion` with:

- `window.Capacitor` and a lifecycle from its `App` plugin (`appStateChange`/`pause`/`resume`;
  `visibilitychange` if the plugin is missing);
- `register: setDeviceKeyStore` and `startWebApp: render`, so the Keychain/Keystore key store is in
  place before `<App />` renders;
- the brand from `brand.toml` (`VITE_APP_NAME`, `VITE_BUNDLE_ID` in `apps/web/vite.config.ts`);
- the web app's privacy events (`apps/web/src/relay/privacyEvents.ts`: panic forget → `forget_recent`,
  unpair → `unpair`);
- `persistentStorage`: an IndexedDB `KeyValueFileStorage` (`apps/web/src/mobile/idbStorage.ts`) that
  only ever receives ciphertext;
- an outbox sender and voice uploader over the E2EE relay session (`outboxSender.ts`).

It then shows a lock overlay whenever the `BiometricGate` is locked (an explicit "Unlock" tap opens
the system prompt) and runs background sync on start, on foreground, on reconnect and when the relay
session comes up, never through the gate.

Before `npm run cap:sync`:

```sh
npm --prefix apps/web run build
npm --prefix apps/mobile run prepare:native   # checks the build, syncs the brand, typechecks and tests
```
