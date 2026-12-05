// Camera QR scanner behind `NativeQrScannerPlugin` (apps/mobile/src/qrScanner.ts).
//
// - CameraX preview + ML Kit barcode scanning restricted to `FORMAT_QR_CODE`; any other `formats`
//   request is refused.
// - The first QR code ends the scan: `{ value }`; back / close: `{ cancelled: true }`.
// - The scanned text carries the pairing secret (`psk`): never logged, never in an error, and the
//   scanner window is `FLAG_SECURE` (no screenshots, blank in recents). The text crosses from the
//   activity to the plugin in-process (result `Intent`), and the JS side validates it.
// - Declare `PairingQrScannerActivity` in the manifest (see apps/mobile/README.md).

package companion.shims

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.os.Bundle
import android.view.WindowManager
import android.widget.FrameLayout
import android.widget.ImageButton
import androidx.activity.ComponentActivity
import androidx.activity.result.ActivityResult
import androidx.camera.core.CameraSelector
import androidx.camera.core.ExperimentalGetImage
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageProxy
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.core.content.ContextCompat
import com.getcapacitor.JSArray
import com.getcapacitor.JSObject
import com.getcapacitor.PermissionState
import com.getcapacitor.Plugin
import com.getcapacitor.PluginCall
import com.getcapacitor.PluginMethod
import com.getcapacitor.annotation.ActivityCallback
import com.getcapacitor.annotation.CapacitorPlugin
import com.getcapacitor.annotation.Permission
import com.getcapacitor.annotation.PermissionCallback
import com.google.mlkit.vision.barcode.BarcodeScanner
import com.google.mlkit.vision.barcode.BarcodeScannerOptions
import com.google.mlkit.vision.barcode.BarcodeScanning
import com.google.mlkit.vision.barcode.common.Barcode
import com.google.mlkit.vision.common.InputImage
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

@CapacitorPlugin(
    name = "PairingQrScanner",
    permissions = [Permission(alias = "camera", strings = [Manifest.permission.CAMERA])],
)
class PairingQrScannerPlugin : Plugin() {
    @PluginMethod
    fun scan(call: PluginCall) {
        val formats: JSArray = call.getArray("formats") ?: return call.reject("invalid")
        if (formats.length() != 1 || formats.opt(0) != "QR_CODE") return call.reject("invalid")
        if (getPermissionState("camera") != PermissionState.GRANTED) {
            requestPermissionForAlias("camera", call, "onCameraPermission")
            return
        }
        launch(call)
    }

    @PermissionCallback
    private fun onCameraPermission(call: PluginCall) {
        if (getPermissionState("camera") == PermissionState.GRANTED) launch(call) else call.reject("unavailable")
    }

    private fun launch(call: PluginCall) {
        val intent = Intent(context, PairingQrScannerActivity::class.java)
        startActivityForResult(call, intent, "onScanResult")
    }

    @ActivityCallback
    private fun onScanResult(call: PluginCall?, result: ActivityResult) {
        if (call == null) return
        when (result.resultCode) {
            Activity.RESULT_OK -> {
                val value = result.data?.getStringExtra(PairingQrScannerActivity.EXTRA_VALUE)
                if (value == null) call.reject("unavailable") else call.resolve(JSObject().put("value", value))
            }
            PairingQrScannerActivity.RESULT_UNAVAILABLE -> call.reject("unavailable")
            else -> call.resolve(JSObject().put("cancelled", true))
        }
    }
}

class PairingQrScannerActivity : ComponentActivity() {
    companion object {
        const val EXTRA_VALUE = "value"
        const val RESULT_UNAVAILABLE = Activity.RESULT_FIRST_USER
    }

    private lateinit var analysisExecutor: ExecutorService
    private lateinit var scanner: BarcodeScanner
    private val done = AtomicBoolean(false)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        val root = FrameLayout(this)
        val previewView = PreviewView(this)
        root.addView(previewView)
        val close = ImageButton(this).apply {
            setImageResource(android.R.drawable.ic_menu_close_clear_cancel)
            contentDescription = getString(android.R.string.cancel)
            setOnClickListener { finishWith(Activity.RESULT_CANCELED, null) }
        }
        root.addView(close, FrameLayout.LayoutParams(FrameLayout.LayoutParams.WRAP_CONTENT, FrameLayout.LayoutParams.WRAP_CONTENT))
        setContentView(root)

        analysisExecutor = Executors.newSingleThreadExecutor()
        // QR only: no other symbology is ever decoded.
        scanner = BarcodeScanning.getClient(
            BarcodeScannerOptions.Builder().setBarcodeFormats(Barcode.FORMAT_QR_CODE).build(),
        )
        val providerFuture = ProcessCameraProvider.getInstance(this)
        providerFuture.addListener({
            try {
                val provider = providerFuture.get()
                val preview = Preview.Builder().build().also { it.surfaceProvider = previewView.surfaceProvider }
                val analysis = ImageAnalysis.Builder()
                    .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                    .build()
                analysis.setAnalyzer(analysisExecutor) { image -> analyze(image) }
                provider.unbindAll()
                provider.bindToLifecycle(this, CameraSelector.DEFAULT_BACK_CAMERA, preview, analysis)
            } catch (_: Exception) {
                finishWith(RESULT_UNAVAILABLE, null)
            }
        }, ContextCompat.getMainExecutor(this))
    }

    @androidx.annotation.OptIn(ExperimentalGetImage::class)
    private fun analyze(image: ImageProxy) {
        val media = image.image
        if (media == null || done.get()) {
            image.close()
            return
        }
        val input = InputImage.fromMediaImage(media, image.imageInfo.rotationDegrees)
        scanner.process(input)
            .addOnSuccessListener { codes ->
                val text = codes.firstOrNull { it.format == Barcode.FORMAT_QR_CODE && it.rawValue != null }?.rawValue
                if (text != null) finishWith(Activity.RESULT_OK, text)
            }
            .addOnCompleteListener { image.close() }
    }

    private fun finishWith(code: Int, value: String?) {
        if (!done.compareAndSet(false, true)) return
        runOnUiThread {
            val data = if (value != null) Intent().putExtra(EXTRA_VALUE, value) else null
            setResult(code, data)
            finish()
        }
    }

    @Deprecated("Back counts as cancel.")
    override fun onBackPressed() {
        finishWith(Activity.RESULT_CANCELED, null)
        @Suppress("DEPRECATION")
        super.onBackPressed()
    }

    override fun onDestroy() {
        super.onDestroy()
        if (::scanner.isInitialized) scanner.close()
        if (::analysisExecutor.isInitialized) analysisExecutor.shutdown()
    }
}
