// `ACTION_SEND` `text/plain` handoff behind `NativeSharePlugin` (apps/mobile/src/bootstrap.ts).
//
// - Accepts only `Intent.ACTION_SEND` with MIME type `text/plain`; streams, images and every other
//   action are ignored (never read).
// - Each share waits in a bounded in-memory buffer (never on disk) until `consumePending`;
//   `clearPending` empties it. The intent is replaced once read so it is not handled twice.
// - Emits `SharedContent` of packages/mobile-bridge/src/shareBridge.ts:
//   `{ text?, title?, sharedAt (epoch ms) }`. Hostile-content filtering (http/https only, caps,
//   control characters) happens in TypeScript (`mapShare`). Nothing is logged.
//
// Manifest: an `ACTION_SEND` / `text/plain` intent filter on the main activity (README).

package companion.shims

import android.content.Intent
import com.getcapacitor.JSArray
import com.getcapacitor.JSObject
import com.getcapacitor.Plugin
import com.getcapacitor.PluginCall
import com.getcapacitor.PluginMethod
import com.getcapacitor.annotation.CapacitorPlugin

@CapacitorPlugin(name = "ShareBridge")
class ShareIntentHandler : Plugin() {
    companion object {
        private const val MAX_PENDING = 20
        private const val MAX_FIELD_CHARS = 16 * 1024
    }

    private val pending = ArrayDeque<JSObject>()

    override fun load() {
        activity?.intent?.let { take(it) }
    }

    override fun handleOnNewIntent(intent: Intent) {
        super.handleOnNewIntent(intent)
        take(intent)
    }

    private fun clip(value: CharSequence?): String? {
        val text = value?.toString()?.takeIf { it.isNotEmpty() } ?: return null
        return if (text.length > MAX_FIELD_CHARS) text.substring(0, MAX_FIELD_CHARS) else text
    }

    private fun take(intent: Intent) {
        if (intent.action != Intent.ACTION_SEND || intent.type != "text/plain") return
        val text = clip(intent.getCharSequenceExtra(Intent.EXTRA_TEXT))
        val title = clip(intent.getStringExtra(Intent.EXTRA_SUBJECT) ?: intent.getStringExtra(Intent.EXTRA_TITLE))
        // Read once: a recreated activity must not deliver the same share again.
        activity?.intent = Intent(Intent.ACTION_MAIN)
        if (text == null && title == null) return
        val share = JSObject().put("sharedAt", System.currentTimeMillis())
        if (text != null) share.put("text", text)
        if (title != null) share.put("title", title)
        synchronized(pending) {
            while (pending.size >= MAX_PENDING) pending.removeFirst()
            pending.addLast(share)
        }
    }

    @PluginMethod
    fun consumePending(call: PluginCall) {
        val out = JSArray()
        synchronized(pending) {
            for (share in pending) out.put(share)
            pending.clear()
        }
        call.resolve(JSObject().put("shares", out))
    }

    @PluginMethod
    fun clearPending(call: PluginCall) {
        synchronized(pending) { pending.clear() }
        call.resolve()
    }
}
