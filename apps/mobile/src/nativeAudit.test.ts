/**
 * Static audit of the native Swift / Kotlin / XML shims in `apps/mobile/native/`. They cannot be
 * compiled here (no Xcode, no Android SDK in CI), so the invariants that matter for security are
 * checked in their source text: no brand, no logging, Keychain accessibility, Keystore AES-GCM,
 * backup exclusions, QR-only scanning, default-deny notifications, fixed error codes.
 */

import assert from "node:assert/strict";
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { BRIDGE_PLUGIN_NAMES, HEALTH_CONNECT_BACKGROUND_METHODS } from "./bootstrap.ts";
import { DEFAULT_KEY } from "./nativeKeyStore.ts";
import { OUTBOX_KEY_NAME } from "./outboxKey.ts";
import { PLUGIN_NAMES } from "./runtime.ts";

const MOBILE = fileURLToPath(new URL("../", import.meta.url));
const NATIVE = join(MOBILE, "native");
const IOS = join(NATIVE, "ios", "Plugins");
const ANDROID = join(NATIVE, "android", "java", "companion", "shims");
const XML = join(NATIVE, "android", "res", "xml");

function walk(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    return statSync(path).isDirectory() ? walk(path) : [path];
  });
}

const read = (path: string) => readFileSync(path, "utf8");
/** Source without comments, so a comment can neither satisfy nor trip a check. */
function code(path: string): string {
  return read(path)
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .replace(/<!--[\s\S]*?-->/g, "")
    .replace(/(^|[^:"])\/\/.*$/gm, "$1");
}

/** The only names the secure storage shims may read or write: the pairing and the outbox key. */
const ALLOWED_KEYS = [DEFAULT_KEY, OUTBOX_KEY_NAME];

/** The string literals between the end of `anchor` and the next `close`. */
function literalsAfter(text: string, anchor: RegExp, close: string): string[] {
  const match = anchor.exec(text);
  assert.ok(match, `${anchor}`);
  const rest = text.slice(match.index + match[0].length);
  const body = rest.slice(0, rest.indexOf(close));
  return [...body.matchAll(/"([^"]*)"/g)].map((m) => m[1]!);
}

const swift = (name: string) => code(join(IOS, name));
const kotlin = (name: string) => code(join(ANDROID, name));

const EXPECTED = [
  "ios/Plugins/DeviceSecureStoragePlugin.swift",
  "ios/Plugins/DeviceBiometricPlugin.swift",
  "ios/Plugins/PairingQrScannerPlugin.swift",
  "ios/Plugins/HealthKitBridgePlugin.swift",
  "ios/Plugins/ShareExtensionBridge.swift",
  "ios/Plugins/CompanionBridgeViewController.swift",
  "ios/Plugins/LanTransportPlugin.swift",
  "android/java/companion/shims/DeviceSecureStoragePlugin.kt",
  "android/java/companion/shims/DeviceBiometricPlugin.kt",
  "android/java/companion/shims/PairingQrScannerPlugin.kt",
  "android/java/companion/shims/HealthConnectPlugin.kt",
  "android/java/companion/shims/HealthConnectBackgroundWorker.kt",
  "android/java/companion/shims/NotificationIngestService.kt",
  "android/java/companion/shims/ShareIntentHandler.kt",
  "android/java/companion/shims/LanTransportPlugin.kt",
  "android/res/drawable/ic_launcher_foreground.xml",
  "android/res/mipmap-anydpi-v26/ic_launcher.xml",
  "android/res/mipmap-anydpi-v26/ic_launcher_round.xml",
  "android/res/values/ic_launcher_background.xml",
  "android/res/xml/backup_rules.xml",
  "android/res/xml/data_extraction_rules.xml",
];

const nativeFiles = walk(NATIVE).filter((f) => /\.(swift|kt|xml)$/.test(f));

describe("native shims: inventory", () => {
  it("has every shim and nothing unexpected", () => {
    const found = nativeFiles.map((f) => f.slice(NATIVE.length + 1).replaceAll("\\", "/")).sort();
    assert.deepEqual(found, [...EXPECTED].sort());
  });

  it("registers under the names the TypeScript side looks up", () => {
    const iosNames = [...nativeFiles.filter((f) => f.endsWith(".swift")).map(code).join("\n").matchAll(/jsName = "([^"]+)"/g)].map((m) => m[1]);
    const androidNames = [...nativeFiles.filter((f) => f.endsWith(".kt")).map(code).join("\n").matchAll(/@CapacitorPlugin\(\s*name = "([^"]+)"/g)].map((m) => m[1]);
    const ios = [
      PLUGIN_NAMES.secureStorage,
      PLUGIN_NAMES.biometric,
      PLUGIN_NAMES.qrScanner,
      BRIDGE_PLUGIN_NAMES.healthKit,
      BRIDGE_PLUGIN_NAMES.share,
      PLUGIN_NAMES.lanTransport,
    ];
    const android = [
      PLUGIN_NAMES.lanTransport,
      PLUGIN_NAMES.secureStorage,
      PLUGIN_NAMES.biometric,
      PLUGIN_NAMES.qrScanner,
      BRIDGE_PLUGIN_NAMES.healthConnect,
      BRIDGE_PLUGIN_NAMES.notifications,
      BRIDGE_PLUGIN_NAMES.share,
    ];
    assert.deepEqual(iosNames.sort(), [...ios].sort());
    assert.deepEqual(androidNames.sort(), [...android].sort());
    const registered = [...swift("CompanionBridgeViewController.swift").matchAll(/registerPluginInstance\((\w+)\(\)\)/g)].map((m) => m[1]);
    const iosClasses = [...nativeFiles.filter((f) => f.endsWith(".swift")).map(code).join("\n").matchAll(/class (\w+): CAPPlugin, CAPBridgedPlugin/g)].map((m) => m[1]);
    assert.deepEqual(registered.sort(), iosClasses.sort());
  });
});

describe("native shims: brand", () => {
  it("never names the product in native code, XML, TypeScript sources or docs of apps/mobile", () => {
    const brand = JSON.parse(read(join(MOBILE, "brand.generated.json"))) as Record<string, string>;
    const sources = readdirSync(join(MOBILE, "src"))
      .filter((f) => f.endsWith(".ts") && !f.endsWith(".test.ts"))
      .map((f) => join(MOBILE, "src", f));
    const files = [...nativeFiles, ...sources, join(MOBILE, "capacitor.config.ts"), join(MOBILE, "package.json"), join(MOBILE, "README.md")];
    const needles = [brand.display_name!, brand.slug!, brand.bundle_id!, brand.bundle_id!.split(".").slice(0, 2).join(".")];
    for (const file of files) {
      const text = read(file).toLowerCase();
      for (const needle of needles) assert.ok(!text.includes(needle.toLowerCase()), `${file} hardcodes ${needle}`);
    }
  });

  it("derives identities at run time", () => {
    assert.match(swift("DeviceSecureStoragePlugin.swift"), /kSecAttrService as String: service/);
    assert.match(swift("DeviceSecureStoragePlugin.swift"), /Bundle\.main\.bundleIdentifier/);
    assert.match(swift("ShareExtensionBridge.swift"), /"group\." \+ id/);
    assert.match(kotlin("DeviceSecureStoragePlugin.kt"), /"\$\{context\.packageName\}:\$key"/);
  });
});

describe("native shims: no logging", () => {
  const LOGGING = /\bLog\.[vdiwe]\(|\bLog\.wtf\(|\bprintln\(|\bprint\(|\bdebugPrint\(|\bdump\(|\bNSLog\(|\bos_log\(|\bLogger\(|\.printStackTrace\(|\bTimber\.|System\.(out|err)/;

  it("has no log or print call anywhere in native code", () => {
    for (const file of nativeFiles.filter((f) => !f.endsWith(".xml"))) {
      assert.doesNotMatch(code(file), LOGGING, file);
    }
  });

  it("rejects only with fixed codes, never an error's text or a value", () => {
    for (const file of nativeFiles.filter((f) => !f.endsWith(".xml"))) {
      const rejects = [...code(file).matchAll(/\.reject\(([^)]*)\)/g)].map((m) => m[1]!.trim());
      for (const arg of rejects) {
        assert.match(arg, /^"(invalid|unavailable|corrupt)"$/, `${file}: reject(${arg})`);
      }
    }
  });
});

describe("native shims: iOS Keychain", () => {
  const text = swift("DeviceSecureStoragePlugin.swift");

  it("uses AfterFirstUnlockThisDeviceOnly and synchronizable false, and nothing weaker", () => {
    assert.match(text, /kSecAttrSynchronizable as String: kCFBooleanFalse/);
    assert.ok((text.match(/kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly/g) ?? []).length >= 2, "pinned on add and update");
    const accessibilities = [...text.matchAll(/kSecAttrAccessible\w+/g)].map((m) => m[0]);
    assert.deepEqual([...new Set(accessibilities)], ["kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly"]);
    assert.doesNotMatch(text, /kCFBooleanTrue|kSecAttrSynchronizableAny|kSecAttrAccessGroup/);
  });

  it("refuses options that disagree with the invariants, and keys off the allowlist", () => {
    assert.match(text, /requiredAccessibility = "after_first_unlock_this_device_only"/);
    assert.match(text, /isStrictFalse\(call\.options\["syncable"\]\)/);
    assert.match(text, /CFBooleanGetTypeID\(\)/);
    assert.deepEqual(literalsAfter(text, /static let allowedKeys: Set<String> = \[/, "]").sort(), [...ALLOWED_KEYS].sort());
    assert.equal((text.match(/allowedKeys/g) ?? []).length, 2, "declared once, checked once");
    assert.match(text, /guard let key = call\.getString\("key"\), DeviceSecureStoragePlugin\.allowedKeys\.contains\(key\)/);
  });
});

describe("native shims: Android Keystore", () => {
  const text = kotlin("DeviceSecureStoragePlugin.kt");

  it("uses AndroidKeyStore AES-256-GCM directly, never EncryptedSharedPreferences", () => {
    assert.match(text, /"AndroidKeyStore"/);
    assert.match(text, /"AES\/GCM\/NoPadding"/);
    assert.match(text, /KEY_BITS = 256/);
    assert.match(text, /IV_BYTES = 12/);
    assert.match(text, /TAG_BITS = 128/);
    assert.match(text, /\.setRandomizedEncryptionRequired\(true\)/);
    assert.match(text, /\.setUserAuthenticationRequired\(false\)/);
    assert.match(text, /cipher\.updateAAD\(aad\(key\)\)/g);
    assert.equal((text.match(/cipher\.updateAAD\(aad\(key\)\)/g) ?? []).length, 2, "AAD on encrypt and decrypt");
    assert.match(text, /catch \(_: AEADBadTagException\) \{\s*return call\.reject\("corrupt"\)/);
    assert.match(text, /\.commit\(\)/);
    assert.doesNotMatch(text, /\.apply\(\)\s*$/m);
    for (const file of nativeFiles) {
      assert.doesNotMatch(code(file), /EncryptedSharedPreferences|MasterKey|androidx\.security\.crypto/, file);
    }
  });

  it("never supplies its own IV or ECB/CBC modes", () => {
    assert.doesNotMatch(text, /Cipher\.ENCRYPT_MODE, secret, /);
    assert.doesNotMatch(text, /SecureRandom|\/ECB\/|\/CBC\//);
  });

  it("refuses options that disagree with the invariants, and keys off the allowlist", () => {
    assert.match(text, /REQUIRED_ACCESSIBILITY = "after_first_unlock_this_device_only"/);
    assert.match(text, /if \(syncable !is Boolean \|\| syncable\) return null/);
    assert.deepEqual(literalsAfter(text, /private val ALLOWED_KEYS = setOf\(/, ")").sort(), [...ALLOWED_KEYS].sort());
    assert.equal((text.match(/ALLOWED_KEYS/g) ?? []).length, 2, "declared once, checked once");
    assert.match(text, /if \(key !in ALLOWED_KEYS\) return null/);
  });
});

describe("native shims: two-key allowlist (#16c)", () => {
  it("allows exactly the pairing and the outbox key, both under the same invariants", () => {
    assert.deepEqual(ALLOWED_KEYS, ["device_pairing.v1", "mobile_outbox_key.v1"]);
    // One code path per platform: every allowlisted key goes through the same checkedKey().
    for (const text of [swift("DeviceSecureStoragePlugin.swift"), kotlin("DeviceSecureStoragePlugin.kt")]) {
      assert.equal((text.match(/checkedKey\(call\)/g) ?? []).length, 3, "get, set and remove all check the key and options");
      for (const name of ALLOWED_KEYS) {
        assert.equal(text.split(`"${name}"`).length - 1, 1, `${name} appears only in the allowlist`);
      }
    }
  });

  it("the outbox key code never logs, never makes the key extractable, and bootstrap never logs", () => {
    const source = code(join(MOBILE, "src", "outboxKey.ts"));
    assert.doesNotMatch(source, /console\.|\bdebugger\b/);
    assert.match(source, /importKey\("raw", raw, \{ name: "AES-GCM", length: 256 \}, false, \["encrypt", "decrypt"\]\)/);
    assert.doesNotMatch(source, /importKey\([^)]*,\s*true\s*,/);
    assert.doesNotMatch(code(join(MOBILE, "src", "bootstrap.ts")), /console\./);
  });
});

describe("native shims: backup exclusions", () => {
  const prefsFile = /const val PREFS_FILE = "([^"]+)"/.exec(kotlin("DeviceSecureStoragePlugin.kt"))![1]!;
  const required = [
    `<exclude domain="sharedpref" path="${prefsFile}.xml" />`,
    `<exclude domain="file" path="outbox/" />`,
    `<exclude domain="database" path="outbox.db" />`,
  ];

  it("excludes the key file and the outbox from Auto Backup (Android 11 and lower)", () => {
    const xml = code(join(XML, "backup_rules.xml"));
    assert.match(xml, /<full-backup-content>/);
    assert.doesNotMatch(xml, /<include /, "an include would make the rules an allowlist of what to back up");
    for (const rule of required) assert.ok(xml.includes(rule), rule);
  });

  it("excludes them from cloud backup and from device transfer (Android 12+)", () => {
    const xml = code(join(XML, "data_extraction_rules.xml"));
    assert.doesNotMatch(xml, /<include /);
    for (const section of ["cloud-backup", "device-transfer"]) {
      const body = new RegExp(`<${section}>([\\s\\S]*?)</${section}>`).exec(xml)?.[1];
      assert.ok(body, `${section} section`);
      for (const rule of required) assert.ok(body.includes(rule), `${section}: ${rule}`);
    }
  });
});

describe("native shims: biometrics", () => {
  it("iOS verifies only on success, biometrics-only unless explicitly asked", () => {
    const text = swift("DeviceBiometricPlugin.swift");
    assert.equal((text.match(/"verified": true/g) ?? []).length, 1);
    assert.match(text, /if success \{\s*call\.resolve\(\["verified": true\]\)/);
    assert.match(text, /allowDeviceCredential \? \.deviceOwnerAuthentication : \.deviceOwnerAuthenticationWithBiometrics/);
    assert.match(text, /isStrictTrue\(call\.options\["allowDeviceCredential"\]\)/);
    assert.match(text, /canEvaluatePolicy\(\.deviceOwnerAuthenticationWithBiometrics/);
    assert.doesNotMatch(text, /call\.reject/);
  });

  it("Android verifies only in onAuthenticationSucceeded, BIOMETRIC_STRONG unless explicitly asked", () => {
    const text = kotlin("DeviceBiometricPlugin.kt");
    assert.equal((text.match(/answer\(true\)/g) ?? []).length, 1);
    assert.match(text, /onAuthenticationSucceeded\([^)]*\) \{\s*answer\(true\)\s*\}/);
    assert.match(text, /call\.data\.opt\("allowDeviceCredential"\) == true/);
    assert.doesNotMatch(text, /BIOMETRIC_WEAK/);
    assert.doesNotMatch(text, /put\("verified", true\)/);
  });
});

describe("native shims: QR scanner", () => {
  it("iOS decodes QR only", () => {
    const text = swift("PairingQrScannerPlugin.swift");
    assert.match(text, /output\.metadataObjectTypes = \[\.qr\]/);
    assert.equal((text.match(/metadataObjectTypes =/g) ?? []).length, 1);
    assert.match(text, /formats == \["QR_CODE"\]/);
  });

  it("Android decodes QR only and keeps the scanner out of screenshots", () => {
    const text = kotlin("PairingQrScannerPlugin.kt");
    assert.match(text, /setBarcodeFormats\(Barcode\.FORMAT_QR_CODE\)/);
    assert.doesNotMatch(text, /FORMAT_ALL_FORMATS|FORMAT_(?!QR_CODE)[A-Z_0-9]+/);
    assert.match(text, /FLAG_SECURE/);
    assert.match(text, /formats\.opt\(0\) != "QR_CODE"/);
  });
});

describe("native shims: notifications and shares", () => {
  it("starts with an empty allowlist and checks it before reading any notification content", () => {
    const text = kotlin("NotificationIngestService.kt");
    assert.match(text, /private var allowed: Set<String> = emptySet\(\)/);
    const check = text.indexOf("if (pkg !in allowed || pkg == packageName) return");
    assert.ok(check > 0, "allowlist check");
    assert.ok(check < text.indexOf(".extras"), "the check comes before extras are read");
    assert.ok(check < text.indexOf("sbn.notification"), "the check comes before the notification is read");
    assert.doesNotMatch(text, /SharedPreferences|openFileOutput|File\(/, "the buffer is memory only");
  });

  it("Android shares accept ACTION_SEND text/plain only", () => {
    const text = kotlin("ShareIntentHandler.kt");
    assert.match(text, /intent\.action != Intent\.ACTION_SEND \|\| intent\.type != "text\/plain"\) return/);
    assert.doesNotMatch(text, /EXTRA_STREAM|ACTION_SEND_MULTIPLE/);
  });

  it("iOS share inbox files are protected and excluded from backup", () => {
    const text = swift("ShareExtensionBridge.swift");
    assert.match(text, /completeUntilFirstUserAuthentication/);
    assert.match(text, /isExcludedFromBackup = true/);
  });

  it("Health Connect is read-only, asks read permissions only, and sends no food names (Issue #75)", () => {
    const text = kotlin("HealthConnectPlugin.kt");
    assert.doesNotMatch(text, /insertRecords|updateRecords|deleteRecords|aggregate|getWritePermission/);
    assert.match(text, /HealthPermission\.getReadPermission\(it\)/);
    assert.match(text, /createRequestPermissionResultContract\(\)\.createIntent\(context, READ_PERMISSIONS\)/);
    // Types not granted are skipped before any read.
    assert.ok(text.indexOf("!in granted) continue") < text.indexOf("client.readRecords("));
    for (const type of ["StepsRecord", "SleepSessionRecord", "RestingHeartRateRecord", "ExerciseSessionRecord", "WeightRecord", "NutritionRecord"]) {
      assert.match(text, new RegExp(`"${type}" to ${type}::class`), type);
    }
    assert.doesNotMatch(text, /record\.name|"name"/, "food names stay on the phone");
  });

  it("HealthKit is read-only", () => {
    const text = swift("HealthKitBridgePlugin.swift");
    assert.match(text, /requestAuthorization\(toShare: \[\]/);
    assert.doesNotMatch(text, /store\.save\(|store\.delete\(/);
  });
});

describe("native shims: LAN-direct transport (Issue #86)", () => {
  const kt = kotlin("LanTransportPlugin.kt");
  const sw = swift("LanTransportPlugin.swift");

  it("Android admits only RFC 1918 / ULA literals, checked before any socket opens", () => {
    assert.match(kt, /a0 == 10 \|\| \(a0 == 172 && a1 in 16\.\.31\) \|\| \(a0 == 192 && a1 == 168\)/);
    assert.match(kt, /is Inet6Address -> \(b\[0\]\.toInt\(\) and 0xfe\) == 0xfc/);
    // No name resolution: literals parsed to bytes in code, and IPv4 dressed as IPv6 is refused.
    assert.match(kt, /if \(\(bytes\.size == 4\) != \(address is Inet4Address\)\) return null/);
    assert.match(kt, /InetAddress\.getByAddress\(bytes\)/);
    assert.doesNotMatch(kt, /getByName|getAllByName/);
    const open = kt.slice(kt.indexOf("fun open(call: PluginCall)"));
    const guard = open.indexOf("if (!isLanUnicast(address)) return call.reject(\"invalid\")");
    assert.ok(guard > 0 && guard < open.indexOf("newWebSocket("), "the guard runs before the WebSocket is created");
    // Discovered services are filtered by the same guard before they are remembered.
    assert.match(kt, /if \(!isLanUnicast\(address\) \|\| port !in 1024\.\.65535\) return/);
  });

  it("iOS admits only RFC 1918 / ULA literals, before connecting and again once connected", () => {
    assert.match(sw, /b\[0\] == 10 \|\| \(b\[0\] == 172 && \(16\.\.\.31\)\.contains\(b\[1\]\)\) \|\| \(b\[0\] == 192 && b\[1\] == 168\)/);
    assert.match(sw, /if address\.asIPv4 != nil \{ return false \}/);
    assert.match(sw, /return \(b\[0\] & 0xfe\) == 0xfc/);
    const open = sw.slice(sw.indexOf("@objc func open("));
    const guard = open.indexOf("LanTransportPlugin.isLanUnicast(host)");
    assert.ok(guard > 0 && guard < open.indexOf("NWConnection(to:"), "the guard runs before the connection exists");
    assert.ok(open.indexOf("LanTransportPlugin.isLanUnicast(peer)") > open.indexOf("case .ready:"), "re-checked on ready");
    assert.match(sw, /params\.prohibitedInterfaceTypes = \[\.cellular\]/);
  });

  it("speaks only wss:// with the daemon certificate pinned by SHA-256, compared in constant time", () => {
    for (const text of [kt, sw]) {
      assert.match(text, /"wss:\/\/\$?/);
      assert.doesNotMatch(text, /"ws:\/\/|"http:\/\//);
    }
    assert.match(kt, /MessageDigest\.getInstance\("SHA-256"\)\.digest\(cert\.encoded\)/);
    assert.match(kt, /MessageDigest\.isEqual\(digest, expected\)/);
    assert.match(kt, /if \(!certMatches\(leaf, expected\)\) throw CertificateException\(\)/);
    assert.match(kt, /\.hostnameVerifier \{ _, session -> peerMatches\(session, expected\) \}/);
    assert.match(kt, /\.proxy\(Proxy\.NO_PROXY\)/);
    assert.match(kt, /\.followRedirects\(false\)/);
    // No accept-everything trust manager or hostname verifier anywhere.
    assert.doesNotMatch(kt, /checkServerTrusted\([^)]*\)\s*\{\s*\}/);
    assert.doesNotMatch(kt, /hostnameVerifier \{[^}]*->\s*true\s*\}/);
    assert.match(sw, /sec_protocol_options_set_verify_block/);
    assert.match(sw, /complete\(LanTransportPlugin\.certMatches\(SecCertificateCopyData\(leaf\) as Data, expected\)\)/);
    assert.match(sw, /Data\(SHA256\.hash\(data: der\)\)/);
    assert.match(sw, /diff \|= a \^ b/);
    assert.doesNotMatch(sw, /complete\(true\)/);
  });

  it("refuses anything but the one LAN path, a 43-character pin and a well-formed service type", () => {
    const path = "^/v1/lan/[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$";
    assert.ok(kt.includes(`Regex("${path}")`), "Android path");
    assert.ok(sw.includes(`"${path}"`), "iOS path");
    assert.match(kt, /if \(port !in 1024\.\.65535 \|\| !LAN_PATH\.matches\(path\) \|\| !PIN\.matches\(pin\)\) return call\.reject\("invalid"\)/);
    assert.match(kt, /val MAX_MESSAGE = 64 \* 1024/);
    assert.match(sw, /static let maxMessage = 64 \* 1024/);
  });

  it("keeps the WebView strict: no cleartext or mixed-content relaxation anywhere", () => {
    const config = read(join(MOBILE, "capacitor.config.ts"));
    assert.match(config, /cleartext: false/);
    assert.match(config, /allowMixedContent: false/);
    assert.doesNotMatch(config, /cleartext: true|allowMixedContent: true/);
    for (const file of nativeFiles) {
      assert.doesNotMatch(
        code(file),
        /usesCleartextTraffic|cleartextTrafficPermitted="true"|NSAllowsArbitraryLoads|NSAllowsLocalNetworking|NSExceptionAllowsInsecureHTTPLoads|setMixedContentMode|MIXED_CONTENT_ALWAYS_ALLOW|setAllowFileAccess\(true\)/,
        file,
      );
    }
  });
});

describe("native shims: LAN-direct review round 1 (Issue #86)", () => {
  const kt = kotlin("LanTransportPlugin.kt");
  const sw = swift("LanTransportPlugin.swift");

  it("iOS opens no socket to an untrusted mDNS advertisement: it resolves over mDNS and checks first (B2)", () => {
    // No raw TCP connection in discovery at all; the only NWConnection is the pinned WSS in open().
    assert.doesNotMatch(sw, /NWParameters\.tcp/);
    assert.equal((sw.match(/NWConnection\(to:/g) ?? []).length, 1, "one connection, in open()");
    assert.ok(sw.indexOf("NWConnection(to:") > sw.indexOf("@objc func open("), "the connection is open()'s");
    const addressed = sw.slice(sw.indexOf("fileprivate func addressed("));
    const guardAt = addressed.indexOf("LanTransportPlugin.isLanUnicast(host)");
    assert.ok(guardAt > 0 && guardAt < addressed.indexOf("found[resolution.hubId] = "), "LAN guard before an address is kept");
    assert.match(sw, /DNSServiceResolve\(/);
    assert.match(sw, /DNSServiceGetAddrInfo\(/);
    const resolved = sw.slice(sw.indexOf("fileprivate func resolved("));
    assert.ok(resolved.indexOf("(1024...65535).contains(Int(port))") < resolved.indexOf("DNSServiceGetAddrInfo("), "port checked first");
    assert.ok(resolved.indexOf('hasSuffix(".local.")') < resolved.indexOf("DNSServiceGetAddrInfo("), "mDNS names only");
    // Only the hub_ids JS asked for, with a bounded wait, and not in the background.
    assert.match(sw, /for id in wanted \{\s*if let result = present\[id\] \{ startResolve\(result, hubId: id\) \}/);
    assert.match(sw, /static let resolveTimeoutMs = 2_000/);
    assert.match(sw, /UIApplication\.didEnterBackgroundNotification/);
  });

  it("iOS registers a connection before it starts, so close() cancels it mid-connect (B1)", () => {
    const open = sw.slice(sw.indexOf("@objc func open("));
    const register = open.indexOf("self.pending[id] = connection");
    assert.ok(register > 0 && register < open.indexOf("connection.start(queue: self.queue)"), "registered before start");
    assert.match(open, /guard self\.pending\[id\] === connection else \{\s*connection\.cancel\(\)/);
    const close = sw.slice(sw.indexOf("@objc func close("));
    assert.match(close, /self\.pending\.removeValue\(forKey: id\)\?\.cancel\(\)/);
  });

  it("iOS fails fast on .waiting and never re-arms a receive after EOF or an error (S2)", () => {
    const open = sw.slice(sw.indexOf("@objc func open("));
    assert.match(open, /case \.waiting:[\s\S]*?failed\(\)/);
    const failed = open.slice(open.indexOf("let failed = {"));
    assert.ok(failed.indexOf("connection.cancel()") < failed.indexOf('call.reject("unavailable")'));
    const receive = sw.slice(sw.indexOf("private func receive("));
    assert.match(receive, /if error != nil \|\| \(context\?\.isFinal \?\? false\) \|\| \(data == nil && metadata\?\.opcode == nil\) \{\s*connection\.cancel\(\)\s*return/);
  });

  it("Android registers sockets under the callbacks' lock, shares one client and parses literals strictly (S1)", () => {
    assert.match(kt, /synchronized\(lock\) \{\s*if \(sockets\.containsKey\(id\)\) return call\.reject\("invalid"\)\s*sockets\[id\] = client\.newWebSocket\(request, listener\)/);
    assert.match(kt, /val answered = AtomicBoolean\(false\)/);
    assert.doesNotMatch(kt, /var answered/);
    assert.equal((kt.match(/OkHttpClient\.Builder\(\)/g) ?? []).length, 1, "one base client");
    assert.match(kt, /baseClient\.newBuilder\(\)/);
    assert.match(kt, /private val IPV4_LITERAL = Regex\("\^\(25\[0-5\]\|2\[0-4\]\[0-9\]\|1\[0-9\]\[0-9\]\|\[1-9\]\?\[0-9\]\)/);
    assert.match(kt, /url\("wss:\/\/\$authority:\$port\$path"\)/);
    assert.match(kt, /val literal = canonical\(address\)/);
  });

  it("forgets endpoints on pause/background, on lost services and when opening them fails (S3)", () => {
    const stop = kt.slice(kt.indexOf("private fun stopBrowsing()"));
    assert.ok(stop.indexOf("found.clear()") > 0 && stop.indexOf("found.clear()") < stop.indexOf("nsd?.stopServiceDiscovery"));
    assert.match(kt, /override fun onServiceLost\(info: NsdServiceInfo\) \{\s*main\.post \{ forget\(info\.serviceName\) \}/);
    assert.match(kt, /if \(registered\) found\.remove\(pin, endpoint\)/);
    const swStop = sw.slice(sw.indexOf("private func stopBrowsing()"));
    assert.ok(swStop.indexOf("found.removeAll()") > 0);
    assert.match(sw, /for id in found\.keys where present\[id\] == nil \{\s*found\.removeValue\(forKey: id\)/);
    assert.match(sw, /self\.evict\(pin, hostText, port\)/);
  });
});

describe("native shims: review round 1", () => {
  it("iOS sets up the camera before presenting, and adds the close button before any early exit (S2)", () => {
    const text = swift("PairingQrScannerPlugin.swift");
    const prepareAt = text.indexOf("guard scanner.prepare() else {");
    assert.ok(prepareAt > 0 && prepareAt < text.indexOf("host.present(scanner"), "prepare() before present");
    const viewDidLoad = text.slice(text.indexOf("override func viewDidLoad()"));
    const closeAt = viewDidLoad.indexOf("view.addSubview(close)");
    assert.ok(closeAt > 0 && closeAt < viewDidLoad.indexOf("guard prepare() else"), "close button before the early return");
  });

  it("Android falls back to the TEE key when a StrongBox HAL throws ProviderException (N2)", () => {
    assert.match(kotlin("DeviceSecureStoragePlugin.kt"), /catch \(_: StrongBoxUnavailableException\) \{[\s\S]*?\} catch \(_: ProviderException\) \{/);
  });
});

const LOGGING_FOR_WORKER = /\bLog\.|\bprintln\(|\bTimber\.|System\.(out|err)|printStackTrace/;

describe("native shims: Health Connect permissions and background sync (Issues #75, #89)", () => {
  const plugin = kotlin("HealthConnectPlugin.kt");
  const worker = kotlin("HealthConnectBackgroundWorker.kt");
  const readme = read(join(MOBILE, "README.md"));
  const doWork = worker.slice(worker.indexOf("override suspend fun doWork()"), worker.indexOf("internal object HealthConnectBackgroundStore"));

  it("names Health Connect permissions with the real android.permission.health. prefix, never the reversed one", () => {
    // #75 live test: `android.health.permission.READ_*` (reversed) is silently ignored by Android,
    // so Health Connect's sheet never opens. Only the README's warning may mention it, never a manifest line.
    for (const file of nativeFiles) assert.doesNotMatch(read(file), /android\.health\.permission\./, file);
    assert.doesNotMatch(readme, /android:name="android\.health\.permission\./);
    const declared = [...readme.matchAll(/<uses-permission android:name="(android\.permission\.health\.[^"]+)"/g)].map((m) => m[1]!);
    assert.deepEqual(declared.sort(), [
      "android.permission.health.READ_EXERCISE",
      "android.permission.health.READ_HEALTH_DATA_IN_BACKGROUND",
      "android.permission.health.READ_NUTRITION",
      "android.permission.health.READ_RESTING_HEART_RATE",
      "android.permission.health.READ_SLEEP",
      "android.permission.health.READ_STEPS",
      "android.permission.health.READ_WEIGHT",
    ]);
    // Read permissions come from the library, never typed out (no typo possible, no write).
    for (const text of [plugin, worker]) {
      assert.doesNotMatch(text, /"android\.permission\.health\.|WRITE_|getWritePermission/);
    }
    assert.match(plugin, /setOf\(HealthPermission\.PERMISSION_READ_HEALTH_DATA_IN_BACKGROUND\)/);
  });

  it("exposes exactly the background methods the TypeScript side looks for", () => {
    for (const method of HEALTH_CONNECT_BACKGROUND_METHODS) {
      assert.match(plugin, new RegExp(`@PluginMethod\\s+fun ${method}\\(call: PluginCall\\)`), method);
    }
  });

  it("schedules one unique 4-hourly periodic job, KEEP, on a connected network with the battery not low", () => {
    assert.match(worker, /const val REPEAT_HOURS = 4L/);
    assert.match(worker, /const val FLEX_HOURS = 1L/);
    assert.match(worker, /PeriodicWorkRequestBuilder<HealthConnectBackgroundWorker>\(\s*REPEAT_HOURS,\s*TimeUnit\.HOURS,\s*FLEX_HOURS,\s*TimeUnit\.HOURS,?\s*\)/);
    assert.match(worker, /\.setRequiredNetworkType\(NetworkType\.CONNECTED\)/);
    assert.match(worker, /\.setRequiresBatteryNotLow\(true\)/);
    assert.match(worker, /enqueueUniquePeriodicWork\(WORK_NAME, ExistingPeriodicWorkPolicy\.KEEP, request\)/);
    assert.doesNotMatch(worker, /OneTimeWorkRequest|ExistingPeriodicWorkPolicy\.(REPLACE|UPDATE|CANCEL_AND_REENQUEUE)|setExpedited|Result\.retry\(\)/);
    // Scheduled only once background reads are granted.
    assert.equal((plugin.match(/HealthConnectBackgroundWorker\.schedule\(context\)/g) ?? []).length, 2);
    assert.match(plugin, /if \(state\.permitted\) \{\s*HealthConnectBackgroundWorker\.schedule\(context\)/);
    assert.match(plugin, /if \(backgroundState\(\)\.permitted\) HealthConnectBackgroundWorker\.schedule\(context\)/);
  });

  it("the worker is read-only, offline and exits before reading anything unless allowed", () => {
    assert.doesNotMatch(worker, /insertRecords|updateRecords|deleteRecords|readRecords|aggregate/);
    assert.doesNotMatch(worker, /okhttp|OkHttp|HttpURLConnection|URL\(|Socket|java\.net|WebSocket/);
    const changes = doWork.indexOf("client.getChanges(");
    assert.ok(changes > 0);
    for (const gate of [
      "getSdkStatus(context) != HealthConnectClient.SDK_AVAILABLE) return Result.success()",
      "PERMISSION_READ_HEALTH_DATA_IN_BACKGROUND !in granted) return Result.success()",
      "if (types.isEmpty()) return Result.success()",
    ]) {
      const at = doWork.indexOf(gate);
      assert.ok(at > 0 && at < changes, gate);
    }
    // Nothing changed and the same position: nothing written at all (N1).
    assert.match(doWork, /if \(pageRecords\.length\(\) > 0 \|\| next != token\) \{/);
    // Only the granted per-record types are encoded, whatever a page holds (N4).
    assert.match(doWork, /if \(types\.values\.none \{ it\.isInstance\(record\) \}\) continue\s+HealthConnectPlugin\.encode\(record\)/);
    // Meals are never staged.
    assert.match(plugin, /STAGED_TYPES: Map<String, KClass<out Record>> = TYPES\.filterKeys \{ it != "NutritionRecord" \}/);
    assert.match(doWork, /HealthConnectPlugin\.STAGED_TYPES\.filter/);
    assert.doesNotMatch(worker, LOGGING_FOR_WORKER);
  });

  it("stages only sealed (Keystore AES-256-GCM), bounded, in noBackupFilesDir", () => {
    assert.match(worker, /File\(context\.noBackupFilesDir, DIR\)/);
    assert.doesNotMatch(worker, /\bfilesDir\b|cacheDir|getExternal|Environment\.|MediaStore|SharedPreferences|openFileOutput|DocumentFile/);
    assert.match(worker, /"AndroidKeyStore"/);
    assert.match(worker, /TRANSFORMATION = "AES\/GCM\/NoPadding"/);
    assert.match(worker, /\.setKeySize\(256\)/);
    assert.match(worker, /\.setRandomizedEncryptionRequired\(true\)/);
    assert.match(worker, /cipher\.init\(Cipher\.ENCRYPT_MODE, getOrCreateKey\(\)\)/, "the Keystore picks the IV");
    assert.doesNotMatch(worker, /SecureRandom|\/ECB\/|\/CBC\//);
    assert.equal((worker.match(/cipher\.updateAAD\(AAD\)/g) ?? []).length, 2);
    // The records file is only ever written sealed.
    assert.equal((worker.match(/RECORDS_FILE\), /g) ?? []).length, 1);
    assert.match(worker, /writeAtomically\(File\(dir\(context\), RECORDS_FILE\), seal\(json\)\)/);
    assert.match(worker, /const val MAX_RECORDS = 2000/);
    assert.match(worker, /if \(current\.length\(\) \+ records\.length\(\) > MAX_RECORDS\) return Commit\.FULL/);
    assert.match(worker, /if \(json\.size > MAX_JSON_BYTES\) return Commit\.FULL/);
    // Unpair / disable: records, token and the key go.
    assert.match(worker, /store\.deleteEntry\(KEY_ALIAS\)/);
  });
});

describe("native shims: Health Connect background sync review round 1 (Issue #89)", () => {
  const worker = kotlin("HealthConnectBackgroundWorker.kt");
  const doWork = worker.slice(worker.indexOf("override suspend fun doWork()"), worker.indexOf("internal object HealthConnectBackgroundStore"));
  const store = worker.slice(worker.indexOf("internal object HealthConnectBackgroundStore"));
  /** Body of a `fun name(` in the store, up to the next top-level member. */
  const fn = (name: string) => {
    const at = store.indexOf(`fun ${name}(`);
    assert.ok(at > 0, name);
    const next = store.slice(at + 1).search(/\n    (private |internal |)fun |\n    enum class /);
    return next < 0 ? store.slice(at) : store.slice(at, at + 1 + next);
  };

  it("B1: clearRecords and wipe bump the generation under the lock", () => {
    assert.match(store, /private var generation = 0L/);
    assert.match(fn("currentGeneration"), /synchronized\(lock\) \{ generation \}/);
    for (const name of ["clearRecords", "wipe"]) {
      assert.match(fn(name), /synchronized\(lock\) \{\s+generation\+\+/, name);
    }
    assert.equal((store.match(/generation\+\+/g) ?? []).length, 2, "only those two bump it");
  });

  it("B1: one commit method, generation and isStopped checked first inside the lock, before any key or file", () => {
    const commit = fn("appendAndSaveToken");
    const locked = commit.indexOf("synchronized(lock) {");
    const guard = commit.indexOf("if (generation != expectedGen || stopped()) return Commit.ABORTED");
    assert.ok(locked > 0 && guard > locked, "the guard is inside the lock");
    for (const later of ["loadRecords(", "seal(", "writeAtomically("]) {
      const at = commit.indexOf(later);
      assert.ok(at > guard, `${later} only after the guard`);
    }
    // Records and token are written in that one critical section.
    assert.match(commit, /writeAtomically\(File\(dir\(context\), RECORDS_FILE\), seal\(json\)\)[\s\S]*writeAtomically\(File\(dir\(context\), TOKEN_FILE\), tokenJson\)/);
    // No other write path: the old separate saveToken / append are gone.
    assert.doesNotMatch(store, /fun saveToken\(|fun append\(/);
    assert.equal((worker.match(/TOKEN_FILE\), tokenJson\)/g) ?? []).length, 1);
    assert.equal((worker.match(/writeAtomically\(/g) ?? []).length, 3, "the definition and the two writes in the commit");
  });

  it("B1: the worker captures the generation before any Health Connect read and commits only through it", () => {
    const gen = doWork.indexOf("val expectedGen = HealthConnectBackgroundStore.currentGeneration()");
    assert.ok(gen > 0);
    for (const read of ["HealthConnectBackgroundStore.token(", "client.getChangesToken(", "client.getChanges("]) {
      const at = doWork.indexOf(read);
      assert.ok(at > gen, `${read} after the generation is taken`);
    }
    assert.match(doWork, /val stopped = \{ isStopped \}/);
    const commits = doWork.match(/HealthConnectBackgroundStore\.appendAndSaveToken\(\s*context, expectedGen, scopeKey, [^,]+, [^,]+, stopped,?\s*\)/g) ?? [];
    assert.equal(commits.length, 4, "first token, expired token, page, oversize page");
    assert.doesNotMatch(doWork, /\.saveToken\(|\.append\(context/);
  });

  it("B1: cancellation is rethrown before the catch-all", () => {
    assert.match(worker, /import kotlinx\.coroutines\.CancellationException/);
    assert.match(doWork, /\} catch \(e: CancellationException\) \{\s+throw e\s+\} catch \(_: Exception\) \{\s+Result\.success\(\)/);
  });

  it("SF1: each page is committed with its own token; a full buffer stops the run there", () => {
    assert.match(doWork, /while \(pages < MAX_PAGES\) \{/);
    assert.match(doWork, /appendAndSaveToken\(\s*context, expectedGen, scopeKey, pageRecords, next, stopped,?\s*\)/);
    assert.match(doWork, /if \(outcome != HealthConnectBackgroundStore\.Commit\.COMMITTED\) break/);
    // The token only moves after a committed page.
    const brk = doWork.indexOf("if (outcome != HealthConnectBackgroundStore.Commit.COMMITTED) break");
    assert.ok(doWork.indexOf("token = next") > brk);
    // No accumulation across pages any more.
    assert.doesNotMatch(doWork, /val staged = JSONArray\(\)/);
  });

  it("SF2: reading never creates a key; only sealing may", () => {
    assert.match(fn("existingKey"), /return store\.getKey\(KEY_ALIAS, null\) as\? SecretKey/);
    assert.doesNotMatch(fn("existingKey"), /KeyGenerator|generateKey/);
    assert.match(fn("unseal"), /val key = existingKey\(\) \?: throw AEADBadTagException\(\)/);
    assert.doesNotMatch(fn("unseal"), /getOrCreateKey/);
    assert.equal((store.match(/getOrCreateKey\(\)/g) ?? []).length, 2, "its definition and seal()");
    assert.match(fn("seal"), /cipher\.init\(Cipher\.ENCRYPT_MODE, getOrCreateKey\(\)\)/);
    assert.doesNotMatch(store, /\bkey\(\)/);
    assert.doesNotMatch(worker, /setIsStrongBoxBacked/, "TEE on purpose; documented in the header and ARCHITECTURE.md");
  });

  it("SF3: schedule and cancel wait for WorkManager", () => {
    assert.match(worker, /enqueueUniquePeriodicWork\(WORK_NAME, ExistingPeriodicWorkPolicy\.KEEP, request\)\s*\.result\.get\(\)/);
    assert.match(worker, /cancelUniqueWork\(WORK_NAME\)\.result\.get\(\)\s+HealthConnectBackgroundStore\.wipe\(context\)/);
  });

  it("N4: UTF-8 everywhere, IV and length checks, temp file removed on a failed write", () => {
    assert.match(store, /AAD = "health_background\.records\.v1"\.toByteArray\(Charsets\.UTF_8\)/);
    assert.doesNotMatch(worker, /\.toByteArray\(\)|readText\(\)|String\(unseal\(file\.readBytes\(\)\)\)/);
    assert.match(fn("seal"), /if \(iv == null \|\| iv\.size != IV_BYTES\) throw IllegalStateException\(\)/);
    assert.match(fn("unseal"), /if \(sealed\.size <= IV_BYTES \+ TAG_BITS \/ 8\) throw AEADBadTagException\(\)/);
    assert.match(fn("writeAtomically"), /try \{\s+tmp\.writeBytes\(bytes\)\s+\} catch \(e: Exception\) \{\s+tmp\.delete\(\)\s+throw e\s+\}/);
  });
});
