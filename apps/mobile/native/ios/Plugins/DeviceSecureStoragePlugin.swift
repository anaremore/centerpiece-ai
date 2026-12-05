// Keychain store behind `NativeSecureStoragePlugin` (apps/mobile/src/nativeKeyStore.ts).
//
// Invariants, enforced here and checked by apps/mobile/src/nativeAudit.test.ts:
// - every item is `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` (never in backups, never
//   migrated to another device) and `kSecAttrSynchronizable = false` (never in iCloud Keychain);
// - a call whose `accessibility` / `syncable` options say anything else is refused;
// - the service is this app's bundle identifier, read at run time (no name in source);
// - only allowlisted keys, printable ASCII values up to 4096 bytes;
// - errors are fixed codes; no OSStatus, no value, nothing is logged.

import Capacitor
import Foundation
import Security

@objc(DeviceSecureStoragePlugin)
public class DeviceSecureStoragePlugin: CAPPlugin, CAPBridgedPlugin {
    public let identifier = "DeviceSecureStoragePlugin"
    public let jsName = "DeviceSecureStorage"
    public let pluginMethods: [CAPPluginMethod] = [
        CAPPluginMethod(name: "isAvailable", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "get", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "set", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "remove", returnType: CAPPluginReturnPromise),
    ]

    /// `DEFAULT_KEY` in nativeKeyStore.ts and `OUTBOX_KEY_NAME` in outboxKey.ts. Nothing else may be
    /// read or written; both get the same accessibility and synchronizable pins.
    static let allowedKeys: Set<String> = ["device_pairing.v1", "mobile_outbox_key.v1"]
    static let requiredAccessibility = "after_first_unlock_this_device_only"
    static let maxValueBytes = 4096

    /// Serializes Keychain access so a concurrent set/remove cannot interleave.
    private let queue = DispatchQueue(label: "secure-storage.serial")

    private var service: String? {
        guard let id = Bundle.main.bundleIdentifier, !id.isEmpty else { return nil }
        return id
    }

    /// The query every operation starts from. Accessibility and synchronizable are always pinned.
    private func baseQuery(service: String, key: String) -> [String: Any] {
        return [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: key,
            kSecAttrSynchronizable as String: kCFBooleanFalse as Any,
            kSecUseDataProtectionKeychain as String: true,
        ]
    }

    /// `syncable` must be the JSON boolean `false` (not 0, not "false", not missing).
    private static func isStrictFalse(_ value: Any?) -> Bool {
        guard let number = value as? NSNumber else { return false }
        return CFGetTypeID(number) == CFBooleanGetTypeID() && number.boolValue == false
    }

    /// The key, if the call's key and options are acceptable.
    private func checkedKey(_ call: CAPPluginCall) -> String? {
        guard let key = call.getString("key"), DeviceSecureStoragePlugin.allowedKeys.contains(key) else { return nil }
        guard call.getString("accessibility") == DeviceSecureStoragePlugin.requiredAccessibility else { return nil }
        guard DeviceSecureStoragePlugin.isStrictFalse(call.options["syncable"]) else { return nil }
        return key
    }

    private static func isPrintableAscii(_ data: Data) -> Bool {
        return !data.isEmpty && data.count <= maxValueBytes && data.allSatisfy { $0 >= 0x21 && $0 <= 0x7e }
    }

    @objc func isAvailable(_ call: CAPPluginCall) {
        // Data protection is available once the device has been unlocked since boot.
        let available = service != nil
        call.resolve(["available": available])
    }

    @objc func get(_ call: CAPPluginCall) {
        guard let key = checkedKey(call) else { return call.reject("invalid") }
        guard let service = service else { return call.reject("unavailable") }
        queue.async {
            var query = self.baseQuery(service: service, key: key)
            query[kSecReturnData as String] = true
            query[kSecMatchLimit as String] = kSecMatchLimitOne
            var item: CFTypeRef?
            let status = SecItemCopyMatching(query as CFDictionary, &item)
            switch status {
            case errSecSuccess:
                guard let data = item as? Data, DeviceSecureStoragePlugin.isPrintableAscii(data),
                      let value = String(data: data, encoding: .ascii) else {
                    return call.reject("corrupt")
                }
                call.resolve(["value": value])
            case errSecItemNotFound:
                call.resolve(["value": NSNull()])
            default:
                // errSecInteractionNotAllowed before first unlock, among others. Code only.
                call.reject("unavailable")
            }
        }
    }

    @objc func set(_ call: CAPPluginCall) {
        guard let key = checkedKey(call) else { return call.reject("invalid") }
        guard let value = call.getString("value"), let data = value.data(using: .ascii),
              DeviceSecureStoragePlugin.isPrintableAscii(data) else {
            return call.reject("invalid")
        }
        guard let service = service else { return call.reject("unavailable") }
        queue.async {
            let query = self.baseQuery(service: service, key: key)
            // Update in place (atomic); re-pin accessibility in case an older item differs.
            let update: [String: Any] = [
                kSecValueData as String: data,
                kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            ]
            var status = SecItemUpdate(query as CFDictionary, update as CFDictionary)
            if status == errSecItemNotFound {
                var add = query
                add[kSecValueData as String] = data
                add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
                status = SecItemAdd(add as CFDictionary, nil)
            }
            if status == errSecSuccess {
                call.resolve()
            } else {
                call.reject("unavailable")
            }
        }
    }

    @objc func remove(_ call: CAPPluginCall) {
        guard let key = checkedKey(call) else { return call.reject("invalid") }
        guard let service = service else { return call.reject("unavailable") }
        queue.async {
            let status = SecItemDelete(self.baseQuery(service: service, key: key) as CFDictionary)
            if status == errSecSuccess || status == errSecItemNotFound {
                call.resolve()
            } else {
                call.reject("unavailable")
            }
        }
    }
}
