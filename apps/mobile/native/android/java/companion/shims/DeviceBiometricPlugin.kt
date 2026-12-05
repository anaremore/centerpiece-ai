// BiometricPrompt behind `NativeBiometricPlugin` (apps/mobile/src/biometricGate.ts).
//
// - `BIOMETRIC_STRONG` (Class 3) by default; `BIOMETRIC_STRONG or DEVICE_CREDENTIAL` only when the
//   call passes `allowDeviceCredential: true` (the JSON boolean) and the OS supports that pair
//   (API 30+); below that it stays `BIOMETRIC_STRONG`.
// - `{ verified: true }` is resolved only in `onAuthenticationSucceeded`. Errors, cancel, lockout or
//   a missing activity resolve `{ verified: false }`; one answer per call. Nothing is logged.

package companion.shims

import android.os.Build
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG
import androidx.biometric.BiometricManager.Authenticators.DEVICE_CREDENTIAL
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import com.getcapacitor.JSObject
import com.getcapacitor.Plugin
import com.getcapacitor.PluginCall
import com.getcapacitor.PluginMethod
import com.getcapacitor.annotation.CapacitorPlugin
import java.util.concurrent.atomic.AtomicBoolean

@CapacitorPlugin(name = "DeviceBiometric")
class DeviceBiometricPlugin : Plugin() {
    companion object {
        private const val MAX_REASON_LENGTH = 200
    }

    private fun authenticators(allowDeviceCredential: Boolean): Int =
        if (allowDeviceCredential && Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            BIOMETRIC_STRONG or DEVICE_CREDENTIAL
        } else {
            BIOMETRIC_STRONG
        }

    @PluginMethod
    fun isAvailable(call: PluginCall) {
        val status = BiometricManager.from(context).canAuthenticate(BIOMETRIC_STRONG)
        call.resolve(JSObject().put("available", status == BiometricManager.BIOMETRIC_SUCCESS))
    }

    @PluginMethod
    fun verify(call: PluginCall) {
        val denied = JSObject().put("verified", false)
        val reason = call.getString("reason")
        if (reason.isNullOrBlank() || reason.length > MAX_REASON_LENGTH) return call.resolve(denied)
        val allowDeviceCredential = call.data.opt("allowDeviceCredential") == true
        val allowed = authenticators(allowDeviceCredential)
        if (BiometricManager.from(context).canAuthenticate(allowed) != BiometricManager.BIOMETRIC_SUCCESS) {
            return call.resolve(denied)
        }
        val host = activity as? FragmentActivity ?: return call.resolve(denied)
        val answered = AtomicBoolean(false)
        fun answer(verified: Boolean) {
            if (answered.compareAndSet(false, true)) call.resolve(JSObject().put("verified", verified))
        }

        host.runOnUiThread {
            val callback = object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    answer(true)
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    answer(false)
                }

                // A single rejected attempt: the prompt stays up and the user may retry.
                override fun onAuthenticationFailed() {}
            }
            val builder = BiometricPrompt.PromptInfo.Builder()
                .setTitle(reason)
                .setAllowedAuthenticators(allowed)
                .setConfirmationRequired(true)
            if (allowed and DEVICE_CREDENTIAL == 0) builder.setNegativeButtonText(host.getString(android.R.string.cancel))
            try {
                BiometricPrompt(host, ContextCompat.getMainExecutor(host), callback).authenticate(builder.build())
            } catch (_: Exception) {
                answer(false)
            }
        }
    }
}
