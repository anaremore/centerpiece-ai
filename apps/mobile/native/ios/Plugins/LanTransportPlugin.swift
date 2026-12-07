// LAN-direct transport behind `NativeLanTransportPlugin` (apps/mobile/src/lanTransport.ts), Issue #86.
//
// - Discovery: `NWBrowser` browses the one Bonjour type the JS side passes (`_<label>-lan._tcp`) and
//   keeps instances whose TXT `id` is a 43-character `hub_id`. To hand the JS side an address, a
//   short TCP probe to the service endpoint reads the IP it reached; only RFC 1918 / ULA literals
//   (`isLanUnicast`) are kept. Names, public, loopback, link-local and IPv4-mapped addresses are
//   dropped.
// - Transport: `NWConnection` with TLS + WebSocket to `wss://<lan ip>:<port>/v1/lan/<tag>` only.
//   The daemon's self-signed certificate is accepted only if its SHA-256 equals the pin (`hub_id`,
//   learned inside an E2EE session), compared in constant time. Cellular is prohibited, proxies are
//   not used, and the connected peer is checked against the LAN guard again before it is used.
//   The WebView's ATS / mixed-content rules are untouched.
// - What crosses is `core-e2ee` ciphertext already; frames over 64 KiB close the socket.
// - Nothing is logged; errors are fixed codes. Info.plist needs `NSLocalNetworkUsageDescription`
//   and the service type in `NSBonjourServices` (see apps/mobile/README.md).

import Capacitor
import CryptoKit
import Foundation
import Network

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
    static let pinPattern = "^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$"
    static let pathPattern = "^/v1/lan/[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$"
    static let servicePattern = "^_[a-z0-9]([a-z0-9-]{0,13}[a-z0-9])?\\._tcp\\.local\\.$"
    static let socketIdPattern = "^lan-[0-9]{1,15}$"

    private let queue = DispatchQueue(label: "lan-transport")
    private var browser: NWBrowser?
    private var browsing: String?
    /// `hub_id` → (IP literal, port), only ever LAN unicast.
    private var found: [String: (String, Int)] = [:]
    private var probing: Set<String> = []
    private var sockets: [String: NWConnection] = [:]

    static func matches(_ value: String, _ pattern: String) -> Bool {
        value.range(of: pattern, options: .regularExpression) != nil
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
            let delay: DispatchTimeInterval = self.found[hubId] == nil ? .milliseconds(waitMs) : .milliseconds(0)
            self.queue.asyncAfter(deadline: .now() + delay) {
                guard let (host, port) = self.found[hubId] else { return call.resolve([:]) }
                call.resolve(["host": host, "port": port])
            }
        }
    }

    private func browse(_ type: String) {
        if browsing == type { return }
        browser?.cancel()
        let browser = NWBrowser(for: .bonjourWithTXTRecord(type: type, domain: "local."), using: .tcp)
        browser.browseResultsChangedHandler = { [weak self] results, _ in
            for result in results {
                guard case let .bonjour(txt) = result.metadata, let id = txt["id"],
                      LanTransportPlugin.matches(id, LanTransportPlugin.pinPattern)
                else { continue }
                self?.probe(result.endpoint, hubId: id)
            }
        }
        browser.stateUpdateHandler = { [weak self] state in
            if case .failed = state {
                self?.queue.async { self?.browser = nil; self?.browsing = nil }
            }
        }
        self.browser = browser
        browsing = type
        browser.start(queue: queue)
    }

    /// Learns which IP the service endpoint is at, by reaching it once over TCP on the LAN.
    private func probe(_ endpoint: NWEndpoint, hubId: String) {
        guard !probing.contains(hubId), found.count < LanTransportPlugin.maxHubs || found[hubId] != nil else { return }
        probing.insert(hubId)
        let params = NWParameters.tcp
        params.prohibitedInterfaceTypes = [.cellular]
        params.preferNoProxies = true
        let connection = NWConnection(to: endpoint, using: params)
        connection.stateUpdateHandler = { [weak self] state in
            guard let self else { return }
            switch state {
            case .ready:
                if case let .hostPort(host, port)? = connection.currentPath?.remoteEndpoint,
                   LanTransportPlugin.isLanUnicast(host), port.rawValue >= 1024,
                   let literal = LanTransportPlugin.literal(host)
                {
                    self.found[hubId] = (literal, Int(port.rawValue))
                }
                connection.cancel()
            case .failed, .cancelled:
                self.probing.remove(hubId)
                if case .failed = state { connection.cancel() }
            default:
                break
            }
        }
        connection.start(queue: queue)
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
        connection.stateUpdateHandler = { [weak self] state in
            guard let self else { return }
            switch state {
            case .ready:
                guard !answered else { return }
                answered = true
                // The peer actually reached must be on the LAN too.
                guard case let .hostPort(peer, _)? = connection.currentPath?.remoteEndpoint,
                      LanTransportPlugin.isLanUnicast(peer)
                else {
                    connection.cancel()
                    return call.reject("unavailable")
                }
                self.sockets[id] = connection
                call.resolve()
                self.receive(id, connection)
            case .failed, .cancelled:
                if !answered {
                    answered = true
                    call.reject("unavailable")
                }
                self.ended(id)
            default:
                break
            }
        }
        queue.async {
            guard self.sockets[id] == nil else { return call.reject("invalid") }
            connection.start(queue: self.queue)
        }
    }

    private func receive(_ id: String, _ connection: NWConnection) {
        connection.receiveMessage { [weak self] data, context, _, error in
            guard let self else { return }
            if error != nil {
                connection.cancel()
                return
            }
            let metadata = context?.protocolMetadata(definition: NWProtocolWebSocket.definition) as? NWProtocolWebSocket.Metadata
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

    private func ended(_ id: String) {
        if sockets.removeValue(forKey: id) != nil {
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
