// LAN-direct transport behind `NativeLanTransportPlugin` (apps/mobile/src/lanTransport.ts), Issue #86.
//
// - Discovery: `NsdManager` browses the one service type the JS side passes (`_<label>-lan._tcp`),
//   resolves each instance and keeps only those whose TXT `id` is a 43-character `hub_id` and whose
//   address is an RFC 1918 / ULA literal (`isLanUnicast`). Names, public, loopback, link-local and
//   IPv4-mapped addresses are dropped.
//   Endpoints are forgotten when the app pauses, when their service is lost and when opening them
//   fails, so a phone away from home or after a DHCP change never dials a stale address.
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
import java.util.concurrent.atomic.AtomicBoolean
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
    /** NSD service name → `hub_id`, so a lost service drops its endpoint. Main thread only. */
    private val names = HashMap<String, String>()
    private val resolveQueue = ArrayDeque<NsdServiceInfo>()
    private var resolving = false
    /** Open sockets by id. Guarded by `lock`, which is held from `newWebSocket` to registration. */
    private val lock = Any()
    private val sockets = HashMap<String, WebSocket>()

    /** One dispatcher and connection pool for every socket; each `open` derives its pinned client. */
    private val baseClient: OkHttpClient by lazy {
        OkHttpClient.Builder()
            .proxy(Proxy.NO_PROXY)
            .followRedirects(false)
            .followSslRedirects(false)
            .retryOnConnectionFailure(false)
            .protocols(listOf(Protocol.HTTP_1_1))
            .connectTimeout(CONNECT_TIMEOUT_S, TimeUnit.SECONDS)
            .pingInterval(PING_S, TimeUnit.SECONDS)
            .build()
    }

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
            override fun onServiceLost(info: NsdServiceInfo) {
                main.post { forget(info.serviceName) }
            }
        }
        discovery = listener
        browsing = type
        manager.discoverServices(type, NsdManager.PROTOCOL_DNS_SD, listener)
    }

    private fun forget(serviceName: String?) {
        val id = names.remove(serviceName ?: return) ?: return
        if (id !in names.values) found.remove(id)
    }

    private fun stopBrowsing() {
        resolveQueue.clear()
        names.clear()
        found.clear()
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
                    // Not after browsing stopped (the app paused): it may be another network now.
                    if (discovery != null) remember(serviceInfo)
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
        val host = canonical(address) ?: return
        if (found.size >= MAX_HUBS && !found.containsKey(id)) return
        found[id] = Endpoint(host, port)
        info.serviceName?.let { names[it] = id }
    }

    @PluginMethod
    fun open(call: PluginCall) {
        val id = call.getString("id") ?: return call.reject("invalid")
        val host = call.getString("host") ?: return call.reject("invalid")
        val port = call.getInt("port") ?: return call.reject("invalid")
        val path = call.getString("path") ?: return call.reject("invalid")
        val pin = call.getString("pin") ?: return call.reject("invalid")
        if (!SOCKET_ID.matches(id)) return call.reject("invalid")
        if (port !in 1024..65535 || !LAN_PATH.matches(path) || !PIN.matches(pin)) return call.reject("invalid")
        val address = lanLiteral(host) ?: return call.reject("invalid")
        if (!isLanUnicast(address)) return call.reject("invalid")
        val literal = canonical(address) ?: return call.reject("invalid")
        val expected = pinBytes(pin) ?: return call.reject("invalid")

        val trust = PinnedTrustManager(expected)
        val tls = SSLContext.getInstance("TLS")
        tls.init(null, arrayOf<TrustManager>(trust), null)
        val client = baseClient.newBuilder()
            .sslSocketFactory(tls.socketFactory, trust)
            // The pin is the identity; the hostname of an IP literal says nothing more.
            .hostnameVerifier { _, session -> peerMatches(session, expected) }
            .build()
        val authority = if (address is Inet6Address) "[$literal]" else literal
        val request = Request.Builder().url("wss://$authority:$port$path").build()
        val endpoint = Endpoint(literal, port)
        val answered = AtomicBoolean(false)
        val listener = object : WebSocketListener() {
            override fun onOpen(webSocket: WebSocket, response: Response) {
                if (!answered.compareAndSet(false, true)) return
                // Closed from JS while connecting: nothing to hand over.
                val registered = synchronized(lock) { sockets[id] === webSocket }
                if (registered) call.resolve() else call.reject("unavailable")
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
                ended(id, webSocket)
            }

            override fun onClosed(webSocket: WebSocket, code: Int, reason: String) {
                ended(id, webSocket)
            }

            override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
                val registered = synchronized(lock) { sockets[id] === webSocket }
                if (answered.compareAndSet(false, true)) {
                    // Failed to open (not closed from JS): the address cached for this hub is stale.
                    if (registered) found.remove(pin, endpoint)
                    call.reject("unavailable")
                }
                ended(id, webSocket)
            }
        }
        // Registered under the lock the callbacks take, so a failure can never run before the
        // socket is in the map (and leave a dead entry behind).
        synchronized(lock) {
            if (sockets.containsKey(id)) return call.reject("invalid")
            sockets[id] = client.newWebSocket(request, listener)
        }
    }

    private fun emitInvalid(id: String) {
        notifyListeners("lanMessage", JSObject().put("id", id).put("invalid", true))
    }

    private fun ended(id: String, socket: WebSocket) {
        // Only this socket's own entry: never one a later `open` registered under the same id.
        val removed = synchronized(lock) {
            if (sockets[id] === socket) sockets.remove(id) != null else false
        }
        if (removed) notifyListeners("lanClosed", JSObject().put("id", id))
    }

    @PluginMethod
    fun send(call: PluginCall) {
        val id = call.getString("id") ?: return call.reject("invalid")
        val data = call.getString("data") ?: return call.reject("invalid")
        val socket = synchronized(lock) { sockets[id] } ?: return call.reject("unavailable")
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
        synchronized(lock) { sockets.remove(id) }?.close(CLOSE_NORMAL, null)
        call.resolve()
    }

    override fun handleOnPause() {
        // No browsing in the background, and nothing found kept: the phone may be elsewhere when it
        // resumes. The next `resolve` starts browsing again.
        main.post { stopBrowsing() }
    }

    override fun handleOnDestroy() {
        main.post { stopBrowsing() }
        val open = synchronized(lock) { sockets.values.toList().also { sockets.clear() } }
        for (socket in open) socket.cancel()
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
        /** 0–255 per octet, no leading zeros. */
        private val IPV4_LITERAL = Regex("^(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(\\.(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])){3}$")
        private val IPV6_GROUP = Regex("^[0-9a-fA-F]{1,4}$")

        /** `_x-lan._tcp.local.` → `_x-lan._tcp`, the form `NsdManager` takes; anything else is refused. */
        fun nsdType(service: String): String? = SERVICE.matchEntire(service)?.groupValues?.get(1)

        /**
         * Parses an IP literal to its bytes here, so no name lookup can ever happen
         * (`InetAddress.getByAddress` takes bytes only). IPv4 in IPv6 clothing, embedded dotted
         * quads and zone ids are refused.
         */
        fun lanLiteral(host: String): InetAddress? {
            val bytes = parseIpv4(host) ?: parseIpv6(host) ?: return null
            val address = try {
                InetAddress.getByAddress(bytes)
            } catch (_: Exception) {
                return null
            }
            // A 16-byte IPv4-mapped address comes back as Inet4Address: refused.
            if ((bytes.size == 4) != (address is Inet4Address)) return null
            return address
        }

        fun parseIpv4(text: String): ByteArray? {
            if (!IPV4_LITERAL.matches(text)) return null
            return text.split('.').map { it.toInt().toByte() }.toByteArray()
        }

        /** Hex groups and at most one `::`, exactly 16 bytes; nothing else. */
        fun parseIpv6(text: String): ByteArray? {
            if (text.length !in 2..39 || ':' !in text) return null
            val halves = text.split("::")
            if (halves.size > 2) return null
            fun groups(part: String): List<String>? =
                if (part.isEmpty()) emptyList() else part.split(':').takeIf { list -> list.all { IPV6_GROUP.matches(it) } }
            val head = groups(halves[0]) ?: return null
            val tail = if (halves.size == 2) groups(halves[1]) ?: return null else emptyList()
            val all = if (halves.size == 2) {
                if (head.size + tail.size > 7) return null
                head + List(8 - head.size - tail.size) { "0" } + tail
            } else {
                head
            }
            if (all.size != 8) return null
            val bytes = ByteArray(16)
            for ((i, group) in all.withIndex()) {
                val value = group.toInt(16)
                bytes[2 * i] = (value shr 8).toByte()
                bytes[2 * i + 1] = value.toByte()
            }
            return bytes
        }

        /** The address as a literal without any scope id: what is dialled and handed to JS. */
        fun canonical(address: InetAddress): String? = try {
            InetAddress.getByAddress(address.address).hostAddress
        } catch (_: Exception) {
            null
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
