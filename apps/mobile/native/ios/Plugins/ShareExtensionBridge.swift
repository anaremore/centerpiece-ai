// Share Extension handoff behind `NativeSharePlugin` (apps/mobile/src/bootstrap.ts).
//
// The Share Extension (a separate target) cannot reach the WebView, so it writes each share as one
// small JSON file into the App Group container; the app's `ShareBridge` plugin reads and deletes
// them. Add this file to **both** targets: `ShareInbox` is Foundation-only, the plugin is compiled
// only where Capacitor is linked.
//
// - The App Group is `group.<app bundle id>`, derived at run time (the extension's bundle id is
//   `<app bundle id>.<extension>`), so no name appears in source.
// - Files are `completeUntilFirstUserAuthentication` and excluded from backup; at most
//   `maxPending` wait, each at most `maxFileBytes`. Anything malformed is deleted unread.
// - Emits `SharedContent` of packages/mobile-bridge/src/shareBridge.ts:
//   `{ url?, title?, text?, sharedAt (epoch ms), shareId }`. Hostile-content filtering (http/https
//   only, caps, control characters) happens in TypeScript (`mapShare`). Nothing is logged.

import Foundation
#if canImport(Capacitor)
import Capacitor
#endif

public enum ShareInbox {
    static let maxPending = 50
    static let maxFileBytes = 64 * 1024
    static let maxFieldChars = 16 * 1024

    /// `group.<app bundle id>`, from the app or from its extension.
    static func appGroupId() -> String? {
        guard var id = Bundle.main.bundleIdentifier, !id.isEmpty else { return nil }
        if Bundle.main.bundleURL.pathExtension == "appex", let dot = id.lastIndex(of: ".") {
            id = String(id[..<dot])
        }
        return "group." + id
    }

    static func directory() -> URL? {
        guard let group = appGroupId(),
              let root = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: group) else {
            return nil
        }
        var dir = root.appendingPathComponent("share-inbox", isDirectory: true)
        do {
            try FileManager.default.createDirectory(
                at: dir,
                withIntermediateDirectories: true,
                attributes: [.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication]
            )
            var values = URLResourceValues()
            values.isExcludedFromBackup = true
            try dir.setResourceValues(values)
        } catch {
            return nil
        }
        return dir
    }

    private static func clip(_ value: String?) -> String? {
        guard let value = value, !value.isEmpty else { return nil }
        return value.count > maxFieldChars ? String(value.prefix(maxFieldChars)) : value
    }

    /// Called by the Share Extension. Returns false if the inbox is full or unavailable.
    @discardableResult
    public static func write(url: String?, title: String?, text: String?) -> Bool {
        guard let dir = directory() else { return false }
        let existing = (try? FileManager.default.contentsOfDirectory(atPath: dir.path)) ?? []
        guard existing.count < maxPending else { return false }
        var entry: [String: Any] = [
            "shareId": UUID().uuidString,
            "sharedAt": (Date().timeIntervalSince1970 * 1000).rounded(),
        ]
        if let url = clip(url) { entry["url"] = url }
        if let title = clip(title) { entry["title"] = title }
        if let text = clip(text) { entry["text"] = text }
        guard entry.count > 2,
              let data = try? JSONSerialization.data(withJSONObject: entry),
              data.count <= maxFileBytes else {
            return false
        }
        let file = dir.appendingPathComponent("\(UUID().uuidString).json")
        do {
            try data.write(to: file, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
            return true
        } catch {
            return false
        }
    }

    /// Strictly parsed entries; every file is deleted whether it parsed or not.
    static func consume() -> [[String: Any]]? {
        guard let dir = directory() else { return nil }
        let names = ((try? FileManager.default.contentsOfDirectory(atPath: dir.path)) ?? []).sorted()
        var out: [[String: Any]] = []
        for name in names {
            let file = dir.appendingPathComponent(name)
            defer { try? FileManager.default.removeItem(at: file) }
            guard name.hasSuffix(".json"), out.count < maxPending,
                  let attrs = try? FileManager.default.attributesOfItem(atPath: file.path),
                  let size = attrs[.size] as? NSNumber, size.intValue <= maxFileBytes,
                  let data = try? Data(contentsOf: file),
                  let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                  let sharedAt = object["sharedAt"] as? Double, sharedAt.isFinite,
                  let shareId = object["shareId"] as? String else {
                continue
            }
            var entry: [String: Any] = ["sharedAt": sharedAt, "shareId": shareId]
            for field in ["url", "title", "text"] {
                if let value = object[field] as? String { entry[field] = value }
            }
            out.append(entry)
        }
        return out
    }

    static func clear() -> Bool {
        guard let dir = directory() else { return false }
        let names = (try? FileManager.default.contentsOfDirectory(atPath: dir.path)) ?? []
        for name in names {
            try? FileManager.default.removeItem(at: dir.appendingPathComponent(name))
        }
        return true
    }
}

#if canImport(Capacitor)
@objc(ShareBridgePlugin)
public class ShareBridgePlugin: CAPPlugin, CAPBridgedPlugin {
    public let identifier = "ShareBridgePlugin"
    public let jsName = "ShareBridge"
    public let pluginMethods: [CAPPluginMethod] = [
        CAPPluginMethod(name: "consumePending", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "clearPending", returnType: CAPPluginReturnPromise),
    ]

    private let queue = DispatchQueue(label: "share-inbox.serial")

    @objc func consumePending(_ call: CAPPluginCall) {
        queue.async {
            guard let shares = ShareInbox.consume() else { return call.reject("unavailable") }
            call.resolve(["shares": shares])
        }
    }

    @objc func clearPending(_ call: CAPPluginCall) {
        queue.async {
            if ShareInbox.clear() { call.resolve() } else { call.reject("unavailable") }
        }
    }
}
#endif
