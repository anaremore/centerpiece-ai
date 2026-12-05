// Android Keystore store behind `NativeSecureStoragePlugin` (apps/mobile/src/nativeKeyStore.ts).
//
// Direct Keystore AES-256-GCM (no `androidx.security.crypto`, which is deprecated):
// - one non-exportable 256-bit `AES/GCM/NoPadding` key in `AndroidKeyStore` (StrongBox when the
//   device has it), randomized encryption required, no user authentication (background sync reads
//   it after first unlock; the foreground UI and approvals are gated by `BiometricPrompt`);
// - each write: a fresh 12-byte IV chosen by the Keystore, AAD `<packageName>:<key>`, so a value
//   cannot be moved to another key or another app's file and still decrypt;
// - only `v1:<iv>:<ciphertext>` is written, to a private `SharedPreferences` file (`PREFS_FILE`)
//   excluded from cloud backup and device transfer (res/xml/backup_rules.xml,
//   data_extraction_rules.xml), with `commit()` (synchronous, atomic file replace);
// - fails closed: an AEAD tag failure, a missing key or any Keystore error is `corrupt` or
//   `unavailable`. Errors are fixed codes; nothing is logged.

package companion.shims

import android.content.Context
import android.content.SharedPreferences
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.util.Base64
import com.getcapacitor.JSObject
import com.getcapacitor.Plugin
import com.getcapacitor.PluginCall
import com.getcapacitor.PluginMethod
import com.getcapacitor.annotation.CapacitorPlugin
import java.security.KeyStore
import java.security.ProviderException
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

@CapacitorPlugin(name = "DeviceSecureStorage")
class DeviceSecureStoragePlugin : Plugin() {
    companion object {
        /** `<PREFS_FILE>.xml` in `shared_prefs/`; named in both backup rule files. */
        const val PREFS_FILE = "device_secure_storage"
        private const val KEY_ALIAS = "device_secure_storage.aes256gcm.v1"
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val KEY_BITS = 256
        private const val TAG_BITS = 128
        private const val IV_BYTES = 12
        private const val FORMAT = "v1"
        private const val MAX_VALUE_BYTES = 4096
        private const val REQUIRED_ACCESSIBILITY = "after_first_unlock_this_device_only"

        /**
         * `DEFAULT_KEY` in nativeKeyStore.ts and `OUTBOX_KEY_NAME` in outboxKey.ts. Nothing else may
         * be read or written; both are sealed alike, each under its own AAD `<packageName>:<key>`.
         */
        private val ALLOWED_KEYS = setOf("device_pairing.v1", "mobile_outbox_key.v1")
    }

    private val lock = Any()

    private fun prefs(): SharedPreferences =
        context.getSharedPreferences(PREFS_FILE, Context.MODE_PRIVATE)

    private fun keyStore(): KeyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

    private fun existingKey(): SecretKey? = keyStore().getKey(KEY_ALIAS, null) as? SecretKey

    private fun spec(strongBox: Boolean): KeyGenParameterSpec {
        val builder = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(KEY_BITS)
            .setRandomizedEncryptionRequired(true)
            .setUserAuthenticationRequired(false)
        if (strongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) builder.setIsStrongBoxBacked(true)
        return builder.build()
    }

    private fun createKey(): SecretKey {
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            try {
                generator.init(spec(strongBox = true))
                return generator.generateKey()
            } catch (_: StrongBoxUnavailableException) {
                // Falls through to the TEE-backed key.
            } catch (_: ProviderException) {
                // Some StrongBox HALs fail this way instead; fall back to the TEE-backed key too.
            }
        }
        generator.init(spec(strongBox = false))
        return generator.generateKey()
    }

    private fun aad(key: String): ByteArray = "${context.packageName}:$key".toByteArray(Charsets.UTF_8)

    /** The key, if the call's key and options are acceptable. */
    private fun checkedKey(call: PluginCall): String? {
        val key = call.getString("key") ?: return null
        if (key !in ALLOWED_KEYS) return null
        if (call.getString("accessibility") != REQUIRED_ACCESSIBILITY) return null
        // `syncable` must be the JSON boolean false: not 0, not "false", not missing.
        val syncable = call.data.opt("syncable")
        if (syncable !is Boolean || syncable) return null
        return key
    }

    private fun isPrintableAscii(bytes: ByteArray): Boolean =
        bytes.isNotEmpty() && bytes.size <= MAX_VALUE_BYTES && bytes.all { it in 0x21..0x7e }

    private fun entryName(key: String) = "entry.$key"

    @PluginMethod
    fun isAvailable(call: PluginCall) {
        val available = try {
            synchronized(lock) { existingKey() ?: createKey() }
            true
        } catch (_: Exception) {
            false
        }
        call.resolve(JSObject().put("available", available))
    }

    @PluginMethod
    fun get(call: PluginCall) {
        val key = checkedKey(call) ?: return call.reject("invalid")
        synchronized(lock) {
            val stored = prefs().getString(entryName(key), null)
                ?: return call.resolve(JSObject().put("value", JSObject.NULL))
            val parts = stored.split(":")
            if (parts.size != 3 || parts[0] != FORMAT) return call.reject("corrupt")
            val iv: ByteArray
            val ciphertext: ByteArray
            try {
                iv = Base64.decode(parts[1], Base64.NO_WRAP)
                ciphertext = Base64.decode(parts[2], Base64.NO_WRAP)
            } catch (_: IllegalArgumentException) {
                return call.reject("corrupt")
            }
            if (iv.size != IV_BYTES || ciphertext.size <= TAG_BITS / 8) return call.reject("corrupt")
            val secret = try {
                existingKey()
            } catch (_: Exception) {
                return call.reject("unavailable")
            } ?: return call.reject("corrupt") // An entry without its key (restored elsewhere, key wiped).
            val plain = try {
                val cipher = Cipher.getInstance(TRANSFORMATION)
                cipher.init(Cipher.DECRYPT_MODE, secret, GCMParameterSpec(TAG_BITS, iv))
                cipher.updateAAD(aad(key))
                cipher.doFinal(ciphertext)
            } catch (_: AEADBadTagException) {
                return call.reject("corrupt")
            } catch (_: Exception) {
                return call.reject("unavailable")
            }
            try {
                if (!isPrintableAscii(plain)) return call.reject("corrupt")
                call.resolve(JSObject().put("value", String(plain, Charsets.US_ASCII)))
            } finally {
                plain.fill(0)
            }
        }
    }

    @PluginMethod
    fun set(call: PluginCall) {
        val key = checkedKey(call) ?: return call.reject("invalid")
        val value = call.getString("value") ?: return call.reject("invalid")
        val plain = value.toByteArray(Charsets.US_ASCII)
        try {
            if (!isPrintableAscii(plain) || String(plain, Charsets.US_ASCII) != value) return call.reject("invalid")
            synchronized(lock) {
                val encoded = try {
                    val secret = existingKey() ?: createKey()
                    val cipher = Cipher.getInstance(TRANSFORMATION)
                    // No IV passed: the Keystore picks a fresh random one (randomized encryption).
                    cipher.init(Cipher.ENCRYPT_MODE, secret)
                    cipher.updateAAD(aad(key))
                    val ciphertext = cipher.doFinal(plain)
                    val iv = cipher.iv
                    if (iv == null || iv.size != IV_BYTES) return call.reject("unavailable")
                    "$FORMAT:${Base64.encodeToString(iv, Base64.NO_WRAP)}:${Base64.encodeToString(ciphertext, Base64.NO_WRAP)}"
                } catch (_: Exception) {
                    return call.reject("unavailable")
                }
                if (prefs().edit().putString(entryName(key), encoded).commit()) {
                    call.resolve()
                } else {
                    call.reject("unavailable")
                }
            }
        } finally {
            plain.fill(0)
        }
    }

    @PluginMethod
    fun remove(call: PluginCall) {
        val key = checkedKey(call) ?: return call.reject("invalid")
        synchronized(lock) {
            if (prefs().edit().remove(entryName(key)).commit()) call.resolve() else call.reject("unavailable")
        }
    }
}
