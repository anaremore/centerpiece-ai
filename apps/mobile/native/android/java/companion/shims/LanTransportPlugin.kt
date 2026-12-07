// LAN-direct transport behind `NativeLanTransportPlugin` (apps/mobile/src/lanTransport.ts), Issue #86.
//
// - Discovery: `NsdManager` browses the one service type the JS side passes (`_<label>-lan._tcp`),
//   resolves each instance and keeps only those whose TXT `id` is a 43-character `hub_id` and whose
//   address is an RFC 1918 / ULA literal (`isLanUnicast`). Names, public, loopback, link-local and
//   IPv4-mapped addresses are dropped.
// - Transport: OkHttp WebSocket to `wss://<lan ip>:<port>/v1/lan/<tag>` only. The daemon's
//   self-signed certificate is accepted only if its SHA-256 equals the pin (`hub_id`, learned inside
//   an E2EE session), compared in constant time; there is no fallback to any other trust. No proxy,
//   no redirects, no cleartext: the app's cleartext ban and the WebView's mixed-content ban stay on.
// - What crosses is `core-e2ee` ciphertext already; frames over 64 KiB close the socket.
// - Nothing is logged; errors are fixed codes.

package companion.shims

import android.content.Context
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.os.Handler
import android.os.Looper
import android.util.Base64
import com.getcapacitor.JSObject
import com.getcapacitor.Plugin
import com.getcapacitor.PluginCall
import com.getcapacitor.PluginMethod
import com.getcapacitor.annotation.CapacitorPlugin
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import okio.ByteString
import okio.ByteString.Companion.toByteString
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.Proxy
import java.security.MessageDigest
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSession
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

@CapacitorPlugin(name = "LanTransport")
class LanTransportPlugin : Plugin() {
    private data class Endpoint(val host: String, val port: Int)

    private val main = Handler(Looper.getMainLooper())
    private var nsd: NsdManager? = null
    private var browsing: String? = null
    private var discovery: NsdManager.DiscoveryListener? = null
    private val found = ConcurrentHashMap<String, Endpoint>()
    private val resolveQueue = ArrayDeque<NsdServiceInfo>()
    private var resolving = false
    private val sockets = ConcurrentHashMap<String, WebSocket>()

    override fun load() {
        nsd = context.getSystemService(Context.NSD_SERVICE) as? NsdManager
    }

    @PluginMethod
    fun resolve(call: PluginCall) {
        val service = call.getString("service") ?: return call.reject("invalid")
        val hubId = call.getString("hubId") ?: return call.reject("invalid")
        val waitMs = (call.getInt("waitMs") ?: 0).coerceIn(0, MAX_WAIT_MS)
        val type = nsdType(service) ?: return call.reject("invalid")
        if (!PIN.matches(hubId)) return call.reject("invalid")
        main.post {
            browse(type)
            main.postDelayed({ answer(call, hubId) }, if (found.containsKey(hubId)) 0L else waitMs.toLong())
        }
    }

    private fun answer(call: PluginCall, hubId: String) {
        val endpoint = found[hubId] ?: return call.resolve(JSObject())
        call.resolve(JSObject().put("host", endpoint.host).put("port", endpoint.port))
    }

    private fun browse(type: String) {
        val manager = nsd ?: return
        if (browsing == type) return
        stopBrowsing()
        val listener = object : NsdManager.DiscoveryListener {
            override fun onDiscoveryStarted(serviceType: String) {}
            override fun onDiscoveryStopped(serviceType: String) {}
            override fun onStartDiscoveryFailed(serviceType: String, errorCode: Int) {
                main.post { if (discovery === this) { discovery = null; browsing = null } }
            }
            override fun onStopDiscoveryFailed(serviceType: String, errorCode: Int) {}
            override fun onServiceFound(info: NsdServiceInfo) {
                main.post { enqueue(info) }
            }
            override fun onServiceLost(info: NsdServiceInfo) {}
        }
        discovery = listener
        browsing = type
        manager.discoverServices(type, NsdManager.PROTOCOL_DNS_SD, listener)
    }

    private fun stopBrowsing() {
        val listener = discovery ?: return
        discovery = null
        browsing = null
        try {
            nsd?.stopServiceDiscovery(listener)
        } catch (_: IllegalArgumentException) {
        }
    }

    // One resolve at a time: older platforms refuse a second with FAILURE_ALREADY_ACTIVE.
    private fun enqueue(info: NsdServiceInfo) {
        if (resolveQueue.size < MAX_PENDING_RESOLVES) resolveQueue.addLast(info)
        resolveNext()
    }

    @Suppress("DEPRECATION")
    private fun resolveNext() {
        val manager = nsd ?: return
        if (resolving) return
        val info = resolveQueue.removeFirstOrNull() ?: return
        resolving = true
        manager.resolveService(info, object : NsdManager.ResolveListener {
            override fun onResolveFailed(serviceInfo: NsdServiceInfo, errorCode: Int) {
                main.post { resolving = false; resolveNext() }
            }
            override fun onServiceResolved(serviceInfo: NsdServiceInfo) {
                main.post {
                    remember(serviceInfo)
                    resolving = false
                    resolveNext()
                }
            }
        })
    }

    @Suppress("DEPRECATION")
    private fun remember(info: NsdServiceInfo) {
        val id = info.attributes["id"]?.let { String(it, Charsets.US_ASCII) } ?: return
        if (!PIN.matches(id)) return
        val address = info.host ?: return
        val port = info.port
        if (!isLanUnicast(address) || port !in 1024..65535) return
        val host = address.hostAddress ?: return
        if (found.size >= MAX_HUBS && !found.containsKey(id)) return
        found[id] = Endpoint(host, port)
    }

    @PluginMethod
    fun open(call: PluginCall) {
        val id = call.getString("id") ?: return call.reject("invalid")
        val host = call.getString("host") ?: return call.reject("invalid")
        val port = call.getInt("port") ?: return call.reject("invalid")
        val path = call.getString("path") ?: return call.reject("invalid")
        val pin = call.getString("pin") ?: return call.reject("invalid")
        if (!SOCKET_ID.matches(id) || sockets.containsKey(id)) return call.reject("invalid")
        if (port !in 1024..65535 || !LAN_PATH.matches(path) || !PIN.matches(pin)) return call.reject("invalid")
        val address = lanLiteral(host) ?: return call.reject("invalid")
        if (!isLanUnicast(address)) return call.reject("invalid")
        val expected = pinBytes(pin) ?: return call.reject("invalid")

        val trust = PinnedTrustManager(expected)
        val tls = SSLContext.getInstance("TLS")
        tls.init(null, arrayOf<TrustManager>(trust), null)
        val client = OkHttpClient.Builder()
            .proxy(Proxy.NO_PROXY)
            .followRedirects(false)
            .followSslRedirects(false)
            .retryOnConnectionFailure(false)
            .protocols(listOf(Protocol.HTTP_1_1))
            .sslSocketFactory(tls.socketFactory, trust)
            // The pin is the identity; the hostname of an IP literal says nothing more.
            .hostnameVerifier { _, session -> peerMatches(session, expected) }
            .connectTimeout(CONNECT_TIMEOUT_S, TimeUnit.SECONDS)
            .pingInterval(PING_S, TimeUnit.SECONDS)
            .build()
        val literal = if (address is Inet6Address) "[$host]" else host
        val request = Request.Builder().url("wss://$literal:$port$path").build()
        var answered = false
        val socket = client.newWebSocket(request, object : WebSocketListener() {
            override fun onOpen(webSocket: WebSocket, response: Response) {
                answered = true
                call.resolve()
            }

            override fun onMessage(webSocket: WebSocket, bytes: ByteString) {
                if (bytes.size > MAX_MESSAGE) {
                    emitInvalid(id)
                    webSocket.close(CLOSE_TOO_BIG, null)
                    return
                }
                val data = Base64.encodeToString(bytes.toByteArray(), Base64.NO_WRAP)
                notifyListeners("lanMessage", JSObject().put("id", id).put("data", data))
            }

            override fun onMessage(webSocket: WebSocket, text: String) {
                emitInvalid(id)
                webSocket.close(CLOSE_PROTOCOL, null)
            }

            override fun onClosing(webSocket: WebSocket, code: Int, reason: String) {
                webSocket.close(CLOSE_NORMAL, null)
                ended(id)
            }

            override fun onClosed(webSocket: WebSocket, code: Int, reason: String) {
                ended(id)
            }

            override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
                if (!answered) {
                    answered = true
                    call.reject("unavailable")
                }
                ended(id)
            }
        })
        sockets[id] = socket
    }

    private fun emitInvalid(id: String) {
        notifyListeners("lanMessage", JSObject().put("id", id).put("invalid", true))
    }

    private fun ended(id: String) {
        if (sockets.remove(id) != null) notifyListeners("lanClosed", JSObject().put("id", id))
    }

    @PluginMethod
    fun send(call: PluginCall) {
        val id = call.getString("id") ?: return call.reject("invalid")
        val data = call.getString("data") ?: return call.reject("invalid")
        val socket = sockets[id] ?: return call.reject("unavailable")
        val bytes = try {
            Base64.decode(data, Base64.NO_WRAP)
        } catch (_: IllegalArgumentException) {
            return call.reject("invalid")
        }
        if (bytes.size > MAX_MESSAGE) return call.reject("invalid")
        if (!socket.send(bytes.toByteString())) return call.reject("unavailable")
        call.resolve()
    }

    @PluginMethod
    fun close(call: PluginCall) {
        val id = call.getString("id") ?: return call.reject("invalid")
        sockets.remove(id)?.close(CLOSE_NORMAL, null)
        call.resolve()
    }

    override fun handleOnPause() {
        // No browsing in the background; the next `resolve` starts it again.
        main.post { stopBrowsing() }
    }

    override fun handleOnDestroy() {
        main.post { stopBrowsing() }
        for (socket in sockets.values) socket.cancel()
        sockets.clear()
    }

    /** Accepts exactly the certificate whose SHA-256 is the pin; nothing else, ever. */
    private class PinnedTrustManager(private val expected: ByteArray) : X509TrustManager {
        override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {
            val leaf = chain.firstOrNull() ?: throw CertificateException()
            if (!certMatches(leaf, expected)) throw CertificateException()
        }

        override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {
            throw CertificateException()
        }

        override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
    }

    companion object {
        private const val MAX_MESSAGE = 64 * 1024
        private const val MAX_WAIT_MS = 1_000
        private const val MAX_HUBS = 8
        private const val MAX_PENDING_RESOLVES = 16
        private const val CONNECT_TIMEOUT_S = 3L
        private const val PING_S = 25L
        private const val CLOSE_NORMAL = 1000
        private const val CLOSE_PROTOCOL = 1002
        private const val CLOSE_TOO_BIG = 1009
        private val PIN = Regex("^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$")
        private val LAN_PATH = Regex("^/v1/lan/[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$")
        private val SERVICE = Regex("^(_[a-z0-9](?:[a-z0-9-]{0,13}[a-z0-9])?\\._tcp)\\.local\\.$")
        private val SOCKET_ID = Regex("^lan-[0-9]{1,15}$")
        private val IPV4_LITERAL = Regex("^[0-9]{1,3}(\\.[0-9]{1,3}){3}$")
        private val IPV6_LITERAL = Regex("^[0-9a-fA-F:]{2,39}$")

        /** `_x-lan._tcp.local.` → `_x-lan._tcp`, the form `NsdManager` takes; anything else is refused. */
        fun nsdType(service: String): String? = SERVICE.matchEntire(service)?.groupValues?.get(1)

        /** Parses an IP literal without any name lookup; IPv4 in IPv6 clothing is refused. */
        fun lanLiteral(host: String): InetAddress? {
            val isV4 = IPV4_LITERAL.matches(host)
            if (!isV4 && !IPV6_LITERAL.matches(host)) return null
            val address = try {
                InetAddress.getByName(host)
            } catch (_: Exception) {
                return null
            }
            if (isV4 != (address is Inet4Address)) return null
            return address
        }

        /** RFC 1918 or ULA `fc00::/7`, as the daemon's `lan_guard::is_lan_unicast_ip`. */
        fun isLanUnicast(address: InetAddress): Boolean {
            val b = address.address
            return when (address) {
                is Inet4Address -> {
                    val a0 = b[0].toInt() and 0xff
                    val a1 = b[1].toInt() and 0xff
                    a0 == 10 || (a0 == 172 && a1 in 16..31) || (a0 == 192 && a1 == 168)
                }
                is Inet6Address -> (b[0].toInt() and 0xfe) == 0xfc
                else -> false
            }
        }

        fun pinBytes(pin: String): ByteArray? = try {
            Base64.decode(pin, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING).takeIf { it.size == 32 }
        } catch (_: IllegalArgumentException) {
            null
        }

        fun certMatches(cert: X509Certificate, expected: ByteArray): Boolean {
            val digest = MessageDigest.getInstance("SHA-256").digest(cert.encoded)
            return MessageDigest.isEqual(digest, expected)
        }

        fun peerMatches(session: SSLSession, expected: ByteArray): Boolean {
            val leaf = try {
                session.peerCertificates.firstOrNull() as? X509Certificate
            } catch (_: Exception) {
                null
            }
            return leaf != null && certMatches(leaf, expected)
        }
    }
}
