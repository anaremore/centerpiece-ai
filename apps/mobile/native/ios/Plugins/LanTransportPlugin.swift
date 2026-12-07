// LAN-direct transport behind `NativeLanTransportPlugin` (apps/mobile/src/lanTransport.ts), Issue #86.
//
// - Discovery: `NWBrowser` browses the one Bonjour type the JS side passes (`_<label>-lan._tcp`) and
//   notes instances whose TXT `id` is a 43-character `hub_id`. Only a `hub_id` the JS side asked
//   for is resolved, and only through mDNS itself (`DNSServiceResolve` for the port and a `.local.`
//   host, `DNSServiceGetAddrInfo` for its addresses), bounded by a timeout. No socket is opened to
//   an untrusted advertisement: an address is kept only if it is an RFC 1918 / ULA literal
//   (`isLanUnicast`) with a port from 1024. Names, public, loopback, link-local and IPv4-mapped
//   addresses are dropped. Browsing stops and every endpoint is forgotten when the app goes to the
//   background; endpoints are also forgotten when their service disappears and when opening them
//   fails, so a phone away from home or after a DHCP change never dials a stale address.
// - Transport: `NWConnection` with TLS + WebSocket to `wss://<lan ip>:<port>/v1/lan/<tag>` only.
//   The daemon's self-signed certificate is accepted only if its SHA-256 equals the pin (`hub_id`,
//   learned inside an E2EE session), compared in constant time. Cellular is prohibited, proxies are
//   not used, and the connected peer is checked against the LAN guard again before it is used.
//   A connection is registered before it starts, so `close` cancels it even while it connects.
//   The WebView's ATS / mixed-content rules are untouched.
// - What crosses is `core-e2ee` ciphertext already; frames over 64 KiB close the socket.
// - Nothing is logged; errors are fixed codes. Info.plist needs `NSLocalNetworkUsageDescription`
//   and the service type in `NSBonjourServices` (see apps/mobile/README.md).

import Capacitor
import CryptoKit
import dnssd
import Foundation
import Network
import UIKit

/// One `hub_id` being resolved over mDNS. Lives in `LanTransportPlugin.resolutions` until finished;
/// its `DNSServiceRef` is deallocated on the plugin's queue before it is dropped, so no callback can
/// outlive it.
private final class Resolution {
    let hubId: String
    let interfaceIndex: UInt32
    weak var owner: LanTransportPlugin?
    var ref: DNSServiceRef?
    var port = 0

    init(hubId: String, interfaceIndex: UInt32, owner: LanTransportPlugin) {
        self.hubId = hubId
        self.interfaceIndex = interfaceIndex
        self.owner = owner
    }

    func stop() {
        if let ref { DNSServiceRefDeallocate(ref) }
        ref = nil
    }
}

@objc(LanTransportPlugin)
public class LanTransportPlugin: CAPPlugin, CAPBridgedPlugin {
    public let identifier = "LanTransportPlugin"
    public let jsName = "LanTransport"
    public let pluginMethods: [CAPPluginMethod] = [
        CAPPluginMethod(name: "resolve", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "open", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "send", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "close", returnType: CAPPluginReturnPromise),
    ]

    static let maxMessage = 64 * 1024
    static let maxWaitMs = 1_000
    static let maxHubs = 8
    static let resolveTimeoutMs = 2_000
    static let pinPattern = "^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$"
    static let pathPattern = "^/v1/lan/[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$"
    static let servicePattern = "^_[a-z0-9]([a-z0-9-]{0,13}[a-z0-9])?\\._tcp\\.local\\.$"
    static let socketIdPattern = "^lan-[0-9]{1,15}$"
    static let noError = DNSServiceErrorType(kDNSServiceErr_NoError)

    // Everything below is touched on `queue` only.
    private let queue = DispatchQueue(label: "lan-transport")
    private var browser: NWBrowser?
    private var browsing: String?
    /// The `hub_id`s the JS side asked for; nothing else is resolved.
    private var wanted: Set<String> = []
    /// `hub_id` → (IP literal, port), only ever LAN unicast.
    private var found: [String: (String, Int)] = [:]
    private var resolutions: [String: Resolution] = [:]
    /// Connections that have started but are not open yet; `close` cancels them too.
    private var pending: [String: NWConnection] = [:]
    private var sockets: [String: NWConnection] = [:]

    static func matches(_ value: String, _ pattern: String) -> Bool {
        value.range(of: pattern, options: .regularExpression) != nil
    }

    override public func load() {
        NotificationCenter.default.addObserver(
            self, selector: #selector(backgrounded), name: UIApplication.didEnterBackgroundNotification, object: nil
        )
    }

    deinit {
        NotificationCenter.default.removeObserver(self)
        let b = browser
        let r = Array(resolutions.values)
        let p = Array(pending.values)
        let s = Array(sockets.values)
        queue.async {
            b?.cancel()
            for resolution in r { resolution.stop() }
            for conn in p { conn.cancel() }
            for conn in s { conn.cancel() }
        }
    }

    /// No browsing in the background, and nothing found kept: the phone may be elsewhere when it
    /// comes back. The next `resolve` starts browsing again.
    @objc func backgrounded() {
        queue.async { self.stopBrowsing() }
    }

    private func stopBrowsing() {
        browser?.cancel()
        browser = nil
        browsing = nil
        wanted.removeAll()
        found.removeAll()
        for resolution in resolutions.values { resolution.stop() }
        resolutions.removeAll()
    }

    @objc func resolve(_ call: CAPPluginCall) {
        guard let service = call.getString("service"), LanTransportPlugin.matches(service, LanTransportPlugin.servicePattern),
              let hubId = call.getString("hubId"), LanTransportPlugin.matches(hubId, LanTransportPlugin.pinPattern)
        else {
            return call.reject("invalid")
        }
        let waitMs = min(max(call.getInt("waitMs") ?? 0, 0), LanTransportPlugin.maxWaitMs)
        let type = String(service.dropLast(".local.".count))
        queue.async {
            self.browse(type)
            if self.wanted.count < LanTransportPlugin.maxHubs || self.wanted.contains(hubId) {
                self.wanted.insert(hubId)
            }
            if let browser = self.browser { self.update(browser.browseResults) }
            let delay: DispatchTimeInterval = self.found[hubId] == nil ? .milliseconds(waitMs) : .milliseconds(0)
            self.queue.asyncAfter(deadline: .now() + delay) {
                guard let endpoint = self.found[hubId] else { return call.resolve([:]) }
                call.resolve(["host": endpoint.0, "port": endpoint.1])
            }
        }
    }

    private func browse(_ type: String) {
        if browsing == type { return }
        stopBrowsing()
        let params = NWParameters()
        params.prohibitedInterfaceTypes = [.cellular]
        let browser = NWBrowser(for: .bonjourWithTXTRecord(type: type, domain: "local."), using: params)
        browser.browseResultsChangedHandler = { [weak self] results, _ in
            self?.update(results)
        }
        browser.stateUpdateHandler = { [weak self, weak browser] state in
            guard let self, case .failed = state, self.browser === browser else { return }
            self.stopBrowsing()
        }
        self.browser = browser
        browsing = type
        browser.start(queue: queue)
    }

    /// Forgets hubs that are no longer advertised and resolves the wanted ones that are.
    private func update(_ results: Set<NWBrowser.Result>) {
        var present: [String: NWBrowser.Result] = [:]
        for result in results {
            guard case let .bonjour(txt) = result.metadata, let id = txt["id"],
                  LanTransportPlugin.matches(id, LanTransportPlugin.pinPattern)
            else { continue }
            present[id] = result
        }
        for id in found.keys where present[id] == nil {
            found.removeValue(forKey: id)
        }
        for (id, resolution) in resolutions where present[id] == nil {
            finish(resolution)
        }
        for id in wanted {
            if let result = present[id] { startResolve(result, hubId: id) }
        }
    }

    /// Asks mDNS for the service's port and host; no connection is made.
    private func startResolve(_ result: NWBrowser.Result, hubId: String) {
        guard resolutions[hubId] == nil, found[hubId] == nil,
              case let .service(name, type, domain, interface) = result.endpoint
        else { return }
        if let interface, interface.type == .cellular { return }
        let resolution = Resolution(hubId: hubId, interfaceIndex: UInt32(interface?.index ?? 0), owner: self)
        let context = Unmanaged.passUnretained(resolution).toOpaque()
        var ref: DNSServiceRef?
        let status = DNSServiceResolve(
            &ref, 0, resolution.interfaceIndex, name, type, domain, LanTransportPlugin.resolvedReply, context
        )
        guard status == LanTransportPlugin.noError, let ref else { return }
        resolution.ref = ref
        guard DNSServiceSetDispatchQueue(ref, queue) == LanTransportPlugin.noError else { return resolution.stop() }
        resolutions[hubId] = resolution
        queue.asyncAfter(deadline: .now() + .milliseconds(LanTransportPlugin.resolveTimeoutMs)) { [weak self, weak resolution] in
            guard let self, let resolution else { return }
            self.finish(resolution)
        }
    }

    private static let resolvedReply: DNSServiceResolveReply = { _, _, _, error, _, host, port, _, _, context in
        guard let context else { return }
        let resolution = Unmanaged<Resolution>.fromOpaque(context).takeUnretainedValue()
        resolution.owner?.resolved(resolution, error: error, host: host, port: UInt16(bigEndian: port))
    }

    private static let addressReply: DNSServiceGetAddrInfoReply = { _, flags, _, error, _, address, _, context in
        guard let context else { return }
        let resolution = Unmanaged<Resolution>.fromOpaque(context).takeUnretainedValue()
        resolution.owner?.addressed(resolution, flags: flags, error: error, address: address)
    }

    /// The port is checked first; then the host's addresses are asked for, over mDNS only.
    fileprivate func resolved(_ resolution: Resolution, error: DNSServiceErrorType, host: UnsafePointer<CChar>?, port: UInt16) {
        guard resolutions[resolution.hubId] === resolution else { return }
        // Copied before the resolve is deallocated, which frees `host`. Only a `.local.` name, so
        // the address lookup stays on mDNS and never goes to a unicast DNS server.
        guard error == LanTransportPlugin.noError, let host, (1024...65535).contains(Int(port)) else {
            return finish(resolution)
        }
        let hostName = String(cString: host)
        guard hostName.lowercased().hasSuffix(".local.") else { return finish(resolution) }
        resolution.stop()
        resolution.port = Int(port)
        let context = Unmanaged.passUnretained(resolution).toOpaque()
        let protocols = DNSServiceProtocol(kDNSServiceProtocol_IPv4) | DNSServiceProtocol(kDNSServiceProtocol_IPv6)
        var ref: DNSServiceRef?
        let status = DNSServiceGetAddrInfo(
            &ref, 0, resolution.interfaceIndex, protocols, hostName, LanTransportPlugin.addressReply, context
        )
        guard status == LanTransportPlugin.noError, let ref else { return finish(resolution) }
        resolution.ref = ref
        guard DNSServiceSetDispatchQueue(ref, queue) == LanTransportPlugin.noError else { return finish(resolution) }
    }

    /// Keeps the first LAN unicast address; anything else waits for another address or the timeout.
    fileprivate func addressed(_ resolution: Resolution, flags: DNSServiceFlags, error: DNSServiceErrorType, address: UnsafePointer<sockaddr>?) {
        guard resolutions[resolution.hubId] === resolution else { return }
        guard error == LanTransportPlugin.noError else { return finish(resolution) }
        guard flags & DNSServiceFlags(kDNSServiceFlagsAdd) != 0, let address,
              let host = LanTransportPlugin.host(address), LanTransportPlugin.isLanUnicast(host),
              let literal = LanTransportPlugin.literal(host), (1024...65535).contains(resolution.port)
        else { return }
        if found.count < LanTransportPlugin.maxHubs || found[resolution.hubId] != nil {
            found[resolution.hubId] = (literal, resolution.port)
        }
        finish(resolution)
    }

    private func finish(_ resolution: Resolution) {
        resolution.stop()
        if resolutions[resolution.hubId] === resolution {
            resolutions.removeValue(forKey: resolution.hubId)
        }
    }

    /// Drops the cached endpoint for `hubId` if it is the one that could not be opened.
    private func evict(_ hubId: String, _ host: String, _ port: Int) {
        if let cached = found[hubId], cached.0 == host, cached.1 == port {
            found.removeValue(forKey: hubId)
        }
    }

    @objc func open(_ call: CAPPluginCall) {
        guard let id = call.getString("id"), LanTransportPlugin.matches(id, LanTransportPlugin.socketIdPattern),
              let hostText = call.getString("host"), let port = call.getInt("port"), (1024...65535).contains(port),
              let path = call.getString("path"), LanTransportPlugin.matches(path, LanTransportPlugin.pathPattern),
              let pin = call.getString("pin"), let expected = LanTransportPlugin.pinBytes(pin),
              let host = LanTransportPlugin.host(hostText), LanTransportPlugin.isLanUnicast(host)
        else {
            return call.reject("invalid")
        }
        let tls = NWProtocolTLS.Options()
        sec_protocol_options_set_verify_block(tls.securityProtocolOptions, { _, trust, complete in
            let secTrust = sec_trust_copy_ref(trust).takeRetainedValue()
            guard let chain = SecTrustCopyCertificateChain(secTrust) as? [SecCertificate], let leaf = chain.first else {
                return complete(false)
            }
            complete(LanTransportPlugin.certMatches(SecCertificateCopyData(leaf) as Data, expected))
        }, queue)
        let ws = NWProtocolWebSocket.Options()
        ws.autoReplyPing = true
        ws.maximumMessageSize = LanTransportPlugin.maxMessage
        let params = NWParameters(tls: tls)
        params.defaultProtocolStack.applicationProtocols.insert(ws, at: 0)
        params.prohibitedInterfaceTypes = [.cellular]
        params.preferNoProxies = true
        let literal = hostText.contains(":") ? "[\(hostText)]" : hostText
        guard let url = URL(string: "wss://\(literal):\(port)\(path)") else { return call.reject("invalid") }
        let connection = NWConnection(to: .url(url), using: params)
        var answered = false
        // Not opened, and not because JS closed it: the cached address for this hub is stale.
        let failed = { [weak self] in
            guard let self, !answered else { return }
            answered = true
            if self.pending[id] === connection {
                self.pending.removeValue(forKey: id)
                self.evict(pin, hostText, port)
            }
            connection.cancel()
            call.reject("unavailable")
        }
        connection.stateUpdateHandler = { [weak self] state in
            guard let self else { return }
            switch state {
            case .ready:
                guard !answered else { return }
                answered = true
                // Closed from JS while it connected: never adopted.
                guard self.pending[id] === connection else {
                    connection.cancel()
                    return call.reject("unavailable")
                }
                self.pending.removeValue(forKey: id)
                // The peer actually reached must be on the LAN too.
                guard case let .hostPort(peer, _)? = connection.currentPath?.remoteEndpoint,
                      LanTransportPlugin.isLanUnicast(peer)
                else {
                    self.evict(pin, hostText, port)
                    connection.cancel()
                    return call.reject("unavailable")
                }
                self.sockets[id] = connection
                call.resolve()
                self.receive(id, connection)
            case .waiting:
                // Refused, unreachable or a pin mismatch: fail now, not when JS gives up waiting.
                failed()
            case .failed, .cancelled:
                failed()
                self.ended(id, connection)
            default:
                break
            }
        }
        queue.async {
            guard self.sockets[id] == nil, self.pending[id] == nil else { return call.reject("invalid") }
            // Registered before it starts, so an early `close` cancels it and a late `.ready` is
            // never adopted.
            self.pending[id] = connection
            connection.start(queue: self.queue)
        }
    }

    private func receive(_ id: String, _ connection: NWConnection) {
        connection.receiveMessage { [weak self] data, context, _, error in
            guard let self else { return }
            let metadata = context?.protocolMetadata(definition: NWProtocolWebSocket.definition) as? NWProtocolWebSocket.Metadata
            // An error, the final message or an empty read without a frame: the peer is gone, and
            // re-arming would spin. Cancel and stop.
            if error != nil || (context?.isFinal ?? false) || (data == nil && metadata?.opcode == nil) {
                connection.cancel()
                return
            }
            switch metadata?.opcode {
            case .binary?:
                guard let data, data.count <= LanTransportPlugin.maxMessage else {
                    self.notifyListeners("lanMessage", data: ["id": id, "invalid": true])
                    connection.cancel()
                    return
                }
                self.notifyListeners("lanMessage", data: ["id": id, "data": data.base64EncodedString()])
            case .text?:
                self.notifyListeners("lanMessage", data: ["id": id, "invalid": true])
                connection.cancel()
                return
            case .close?:
                connection.cancel()
                return
            default:
                break
            }
            self.receive(id, connection)
        }
    }

    private func ended(_ id: String, _ connection: NWConnection) {
        if pending[id] === connection { pending.removeValue(forKey: id) }
        if sockets[id] === connection {
            sockets.removeValue(forKey: id)
            notifyListeners("lanClosed", data: ["id": id])
        }
    }

    @objc func send(_ call: CAPPluginCall) {
        guard let id = call.getString("id"), let text = call.getString("data"),
              let data = Data(base64Encoded: text), data.count <= LanTransportPlugin.maxMessage
        else {
            return call.reject("invalid")
        }
        queue.async {
            guard let connection = self.sockets[id] else { return call.reject("unavailable") }
            let metadata = NWProtocolWebSocket.Metadata(opcode: .binary)
            let context = NWConnection.ContentContext(identifier: "frame", metadata: [metadata])
            connection.send(content: data, contentContext: context, isComplete: true, completion: .contentProcessed { error in
                if error == nil { call.resolve() } else { call.reject("unavailable") }
            })
        }
    }

    @objc func close(_ call: CAPPluginCall) {
        guard let id = call.getString("id") else { return call.reject("invalid") }
        queue.async {
            self.pending.removeValue(forKey: id)?.cancel()
            self.sockets[id]?.cancel()
            call.resolve()
        }
    }

    /// An IP literal without any name lookup; IPv4 in IPv6 clothing is refused.
    static func host(_ text: String) -> NWEndpoint.Host? {
        if let v4 = IPv4Address(text), !text.contains(":") { return .ipv4(v4) }
        if let v6 = IPv6Address(text), text.contains(":") { return .ipv6(v6) }
        return nil
    }

    /// The address in a `sockaddr` from `DNSServiceGetAddrInfo`, without any name lookup.
    static func host(_ address: UnsafePointer<sockaddr>) -> NWEndpoint.Host? {
        switch Int32(address.pointee.sa_family) {
        case AF_INET:
            return address.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { pointer in
                var raw = pointer.pointee.sin_addr
                return IPv4Address(Data(bytes: &raw, count: MemoryLayout<in_addr>.size)).map { .ipv4($0) }
            }
        case AF_INET6:
            return address.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { pointer in
                var raw = pointer.pointee.sin6_addr
                return IPv6Address(Data(bytes: &raw, count: MemoryLayout<in6_addr>.size)).map { .ipv6($0) }
            }
        default:
            return nil
        }
    }

    static func literal(_ host: NWEndpoint.Host) -> String? {
        switch host {
        case let .ipv4(address): return address.rawValue.map(String.init).joined(separator: ".")
        case let .ipv6(address):
            let bytes = [UInt8](address.rawValue)
            return stride(from: 0, to: 16, by: 2).map { String(format: "%x", (UInt16(bytes[$0]) << 8) | UInt16(bytes[$0 + 1])) }
                .joined(separator: ":")
        default: return nil
        }
    }

    /// RFC 1918 or ULA `fc00::/7`, as the daemon's `lan_guard::is_lan_unicast_ip`.
    static func isLanUnicast(_ host: NWEndpoint.Host) -> Bool {
        switch host {
        case let .ipv4(address):
            let b = [UInt8](address.rawValue)
            return b[0] == 10 || (b[0] == 172 && (16...31).contains(b[1])) || (b[0] == 192 && b[1] == 168)
        case let .ipv6(address):
            if address.asIPv4 != nil { return false }
            let b = [UInt8](address.rawValue)
            return (b[0] & 0xfe) == 0xfc
        default:
            return false
        }
    }

    static func pinBytes(_ pin: String) -> Data? {
        guard matches(pin, pinPattern) else { return nil }
        let b64 = pin.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/") + "="
        guard let data = Data(base64Encoded: b64), data.count == 32 else { return nil }
        return data
    }

    /// SHA-256 of the certificate DER against the pin, in constant time.
    static func certMatches(_ der: Data, _ expected: Data) -> Bool {
        let digest = Data(SHA256.hash(data: der))
        guard digest.count == expected.count else { return false }
        var diff: UInt8 = 0
        for (a, b) in zip(digest, expected) { diff |= a ^ b }
        return diff == 0
    }
}
