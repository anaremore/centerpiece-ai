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
| `src/lanTransport.ts` | Issue #86: `capacitorLanTransport`, the web app's `LanTransport` over the native `LanTransport` plugin (RFC 1918 / ULA literals, one `/v1/lan/<tag>` path and a 43-character pin only; JS-chosen socket ids; 64 KiB frames). |
| `src/outboxKey.ts` | `loadOrCreateOutboxKey` / `deleteOutboxKey`: the outbox key (`mobile_outbox_key.v1`) in `DeviceSecureStorage`, imported as a non-extractable AES-GCM-256 `CryptoKey`; deleted on unpair. |
| `native/ios/Plugins/*.swift` | `DeviceSecureStorage` (Keychain), `DeviceBiometric` (LAContext), `PairingQrScanner` (AVFoundation, QR only), `HealthKitBridge` (read-only), `ShareBridge` + `ShareInbox` (App Group handoff), `LanTransport` (`NWBrowser` + pinned `NWConnection` WSS, Issue #86), `CompanionBridgeViewController` (registration). |
| `native/android/java/companion/shims/*.kt` | `DeviceSecureStorage` (Keystore AES-256-GCM), `DeviceBiometric` (BiometricPrompt), `PairingQrScanner` (CameraX + ML Kit, QR only), `HealthConnect` (read-only; steps, sleep, resting HR, workouts, weight, meals/macros), `NotificationIngest` (+ `NotificationIngestService`), `ShareBridge` (`ShareIntentHandler`), `LanTransport` (`NsdManager` + pinned OkHttp WSS, Issue #86). |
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
   (texts from your brand; no write usage key is needed), and for LAN-direct (Issue #86)
   `NSLocalNetworkUsageDescription` plus `NSBonjourServices` = `["_<slug>-lan._tcp"]` (the slug from
   `brand.generated.json`, cut as `lanServiceType` does). Add **no** ATS exception: the LAN path is
   `wss://` with a pinned certificate, never cleartext.
6. Share Extension: add a Share Extension target, give it the same App Group, add
   `ShareExtensionBridge.swift` to it too and call `ShareInbox.write(url:title:text:)` from its
   view controller, then complete the request.
7. Build and run on a device (Keychain data protection and Face ID need real hardware).

### Android (Android Studio)

1. Copy or symlink `native/android/java/companion/shims/` into `android/app/src/main/java/companion/shims/`
   and `native/android/res/xml/*.xml` into `android/app/src/main/res/xml/`.
2. `android/app/build.gradle` dependencies: `androidx.biometric:biometric`,
   `androidx.camera:camera-camera2`, `camera-lifecycle`, `camera-view`,
   `com.google.mlkit:barcode-scanning`, `androidx.health.connect:connect-client` (1.1.0 or later:
   background reads and the Changes API), `org.jetbrains.kotlinx:kotlinx-coroutines-android`,
   `com.squareup.okhttp3:okhttp` (4.12 or later, for `LanTransportPlugin`) and
   `androidx.work:work-runtime-ktx:2.12.0` (for `HealthConnectBackgroundWorker`, Issue #89); enable Kotlin. `minSdk` 28 or higher. Leave cleartext traffic
   off (no `usesCleartextTraffic`, no `network_security_config` exception): LAN-direct is `wss://`.
3. Register the plugins in the generated `MainActivity`, **before** `super.onCreate`:
   ```kotlin
   registerPlugin(companion.shims.DeviceSecureStoragePlugin::class.java)
   registerPlugin(companion.shims.DeviceBiometricPlugin::class.java)
   registerPlugin(companion.shims.PairingQrScannerPlugin::class.java)
   registerPlugin(companion.shims.HealthConnectPlugin::class.java)
   registerPlugin(companion.shims.NotificationIngestPlugin::class.java)
   registerPlugin(companion.shims.ShareIntentHandler::class.java)
   registerPlugin(companion.shims.LanTransportPlugin::class.java)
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
   <!-- Health Connect reads (note the `android.permission.health.` prefix). -->
   <uses-permission android:name="android.permission.health.READ_STEPS" />
   <uses-permission android:name="android.permission.health.READ_SLEEP" />
   <uses-permission android:name="android.permission.health.READ_RESTING_HEART_RATE" />
   <uses-permission android:name="android.permission.health.READ_EXERCISE" />
   <uses-permission android:name="android.permission.health.READ_WEIGHT" />
   <uses-permission android:name="android.permission.health.READ_NUTRITION" />
   <!-- Issue #89, optional: asked only when "Background sync (every 4h)" is switched on. -->
   <uses-permission android:name="android.permission.health.READ_HEALTH_DATA_IN_BACKGROUND" />
   <queries><package android:name="com.google.android.apps.healthdata" /></queries>
   ```
   On the main activity, an `ACTION_SEND` / `text/plain` intent filter for shares and the Health
   Connect rationale filter (Android 13 and older); inside `<application>`, the Android 14+ alias.
   Without them Health Connect's permission sheet does not open:
   ```xml
   <intent-filter>
     <action android:name="androidx.health.ACTION_SHOW_PERMISSIONS_RATIONALE" />
   </intent-filter>
   ...
   <activity-alias android:name="ViewPermissionUsageActivity" android:exported="true"
       android:targetActivity=".MainActivity"
       android:permission="android.permission.START_VIEW_PERMISSION_USAGE">
     <intent-filter>
       <action android:name="android.intent.action.VIEW_PERMISSION_USAGE" />
       <category android:name="android.intent.category.HEALTH_PERMISSIONS" />
     </intent-filter>
   </activity-alias>
   ```
5. Notification access is granted by the user in system settings, and the notification allowlist
   starts empty. Health Connect read permissions are asked from Settings → Devices → Health Connect
   ("Connect Health Connect" opens Health Connect's own sheet); the shim only reads what is granted.
   For meals and macros, also let the food diary app (e.g. MyFitnessPal) write to Health Connect in
   its own settings; it then syncs on every app open, resume and reconnect (30 days on the first).
   "Background sync (every 4h)" (Issue #89, shown only where Health Connect offers background reads)
   asks for `READ_HEALTH_DATA_IN_BACKGROUND` and schedules `HealthConnectBackgroundWorker` with
   WorkManager's default initializer (nothing to add to the manifest). The worker never uses the
   network: it seals new records under a Keystore key in `noBackupFilesDir` (never backed up) for
   the app's next sync. Declining changes nothing; foreground sync works the same.
6. Updating an existing generated project: delete `HealthConnectBridgePlugin.kt` from
   `android/app/src/main/java/companion/shims/`, copy `HealthConnectPlugin.kt`, change the
   `registerPlugin` line, and fix the permission names above (`android.health.permission.*` is wrong).
7. Build with JDK 21 (Android Studio's bundled JBR works): `./gradlew assembleDebug`.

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
