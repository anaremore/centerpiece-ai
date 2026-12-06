// Notification ingest behind `NativeNotificationPlugin` (apps/mobile/src/bootstrap.ts).
//
// Default deny, enforced before a notification is looked at:
// - the allowlist starts empty and lives in memory only; after a restart nothing is forwarded until
//   the app pushes its list again (`setAllowedPackages`);
// - `onNotificationPosted` returns before reading `extras` for any package not on the list, and
//   never forwards this app's own notifications;
// - forwarded notifications wait in a bounded in-memory buffer (never on disk) until `drain`;
//   `clear` (forget-recent, unpair) empties it.
// TypeScript (`mapNotification`) applies the rest: password managers, system categories, secret /
// redacted / sensitive content, OTP and 2FA text. Notification content is never logged.
//
// Manifest: declare the service with `android.permission.BIND_NOTIFICATION_LISTENER_SERVICE` and
// the `android.service.notification.NotificationListenerService` intent filter (README).

package companion.shims

import android.app.Notification
import android.os.Build
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification
import com.getcapacitor.JSArray
import com.getcapacitor.JSObject
import com.getcapacitor.Plugin
import com.getcapacitor.PluginCall
import com.getcapacitor.PluginMethod
import com.getcapacitor.annotation.CapacitorPlugin

class NotificationIngestService : NotificationListenerService() {
    companion object {
        private const val MAX_BUFFERED = 200
        private const val MAX_FIELD_CHARS = 8 * 1024
        private const val MAX_ALLOWED = 200
        private val PACKAGE_NAME = Regex("^[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+$")

        /** Packages the user picked. Empty means forward nothing. */
        @Volatile
        private var allowed: Set<String> = emptySet()
        private val buffer = ArrayDeque<JSObject>()

        /** Replaces the allowlist; refuses anything that is not a list of package names. */
        fun setAllowed(packages: List<String>): Boolean {
            if (packages.size > MAX_ALLOWED) return false
            if (!packages.all { it.length <= 255 && PACKAGE_NAME.matches(it) }) return false
            allowed = packages.toSet()
            synchronized(buffer) { buffer.removeAll { it.optString("packageName") !in allowed } }
            return true
        }

        fun drain(): JSArray = synchronized(buffer) {
            val out = JSArray()
            for (item in buffer) out.put(item)
            buffer.clear()
            out
        }

        fun clear() = synchronized(buffer) { buffer.clear() }

        private fun clip(value: CharSequence?): String? {
            val text = value?.toString() ?: return null
            return if (text.length > MAX_FIELD_CHARS) text.substring(0, MAX_FIELD_CHARS) else text
        }
    }

    override fun onNotificationPosted(sbn: StatusBarNotification) {
        val pkg = sbn.packageName ?: return
        // Default deny: nothing about a package off the list is read.
        if (pkg !in allowed || pkg == packageName) return
        val notification = sbn.notification ?: return
        val extras = notification.extras
        val item = JSObject()
            .put("packageName", pkg)
            .put("key", sbn.key)
            .put("postTime", sbn.postTime)
            .put("category", notification.category)
            .put("visibility", notification.visibility)
            .put("isOngoing", sbn.isOngoing)
            .put("isGroupSummary", (notification.flags and Notification.FLAG_GROUP_SUMMARY) != 0)
            .put("title", clip(extras?.getCharSequence(Notification.EXTRA_TITLE)))
            .put("text", clip(extras?.getCharSequence(Notification.EXTRA_TEXT)))
            .put("bigText", clip(extras?.getCharSequence(Notification.EXTRA_BIG_TEXT)))
            .put("subText", clip(extras?.getCharSequence(Notification.EXTRA_SUB_TEXT)))
        if (Build.VERSION.SDK_INT >= 35) {
            val ranking = Ranking()
            if (currentRanking?.getRanking(sbn.key, ranking) == true) {
                val secretOverride =
                    ranking.lockscreenVisibilityOverride == Notification.VISIBILITY_SECRET
                item.put("hasSensitiveContent", secretOverride)
            }
        }
        synchronized(buffer) {
            // The list may have changed while this one was read.
            if (pkg !in allowed) return
            while (buffer.size >= MAX_BUFFERED) buffer.removeFirst()
            buffer.addLast(item)
        }
    }
}

@CapacitorPlugin(name = "NotificationIngest")
class NotificationIngestPlugin : Plugin() {
    @PluginMethod
    fun setAllowedPackages(call: PluginCall) {
        val array = call.getArray("packages") ?: return call.reject("invalid")
        val packages = ArrayList<String>(array.length())
        for (i in 0 until array.length()) {
            val name = array.opt(i) as? String ?: return call.reject("invalid")
            packages.add(name)
        }
        if (NotificationIngestService.setAllowed(packages)) call.resolve() else call.reject("invalid")
    }

    @PluginMethod
    fun drain(call: PluginCall) {
        call.resolve(JSObject().put("notifications", NotificationIngestService.drain()))
    }

    @PluginMethod
    fun clear(call: PluginCall) {
        NotificationIngestService.clear()
        call.resolve()
    }
}
