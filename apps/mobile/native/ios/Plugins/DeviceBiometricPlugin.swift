// Face ID / Touch ID behind `NativeBiometricPlugin` (apps/mobile/src/biometricGate.ts).
//
// - `deviceOwnerAuthenticationWithBiometrics` by default; the device passcode is offered only if
//   the call passes `allowDeviceCredential: true` (the JSON boolean, nothing else).
// - `{ verified: true }` only from a successful evaluation; cancel, failure, lockout, a missing
//   reason or any error answer `{ verified: false }`. Nothing about the error is passed on or logged.
// - A fresh `LAContext` per prompt, with no reuse window, so an earlier unlock never counts.

import Capacitor
import Foundation
import LocalAuthentication

@objc(DeviceBiometricPlugin)
public class DeviceBiometricPlugin: CAPPlugin, CAPBridgedPlugin {
    public let identifier = "DeviceBiometricPlugin"
    public let jsName = "DeviceBiometric"
    public let pluginMethods: [CAPPluginMethod] = [
        CAPPluginMethod(name: "isAvailable", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "verify", returnType: CAPPluginReturnPromise),
    ]

    static let maxReasonLength = 200

    private static func isStrictTrue(_ value: Any?) -> Bool {
        guard let number = value as? NSNumber else { return false }
        return CFGetTypeID(number) == CFBooleanGetTypeID() && number.boolValue == true
    }

    @objc func isAvailable(_ call: CAPPluginCall) {
        let context = LAContext()
        var error: NSError?
        let available = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error)
        call.resolve(["available": available])
    }

    @objc func verify(_ call: CAPPluginCall) {
        guard let reason = call.getString("reason"),
              !reason.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              reason.count <= DeviceBiometricPlugin.maxReasonLength else {
            return call.resolve(["verified": false])
        }
        let allowDeviceCredential = DeviceBiometricPlugin.isStrictTrue(call.options["allowDeviceCredential"])
        let policy: LAPolicy = allowDeviceCredential ? .deviceOwnerAuthentication : .deviceOwnerAuthenticationWithBiometrics

        let context = LAContext()
        context.touchIDAuthenticationAllowableReuseDuration = 0
        if !allowDeviceCredential {
            // Hide the "Enter Password" button: biometrics only.
            context.localizedFallbackTitle = ""
        }
        var error: NSError?
        guard context.canEvaluatePolicy(policy, error: &error) else {
            return call.resolve(["verified": false])
        }
        context.evaluatePolicy(policy, localizedReason: reason) { success, _ in
            context.invalidate()
            if success {
                call.resolve(["verified": true])
            } else {
                call.resolve(["verified": false])
            }
        }
    }
}
