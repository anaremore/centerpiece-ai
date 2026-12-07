// Periodic, read-only Health Connect check (Issue #89), opt-in from Settings → Devices.
//
// - Scheduled by `HealthConnectPlugin.enableBackgroundSync` as one unique `PeriodicWorkRequest`
//   (every 4 h, flex 1 h, `ExistingPeriodicWorkPolicy.KEEP`) that runs only on a connected network
//   with the battery not low, so Android batches it into a Doze maintenance window.
// - It does no network I/O at all: it asks Health Connect (on-device IPC) what changed since its
//   stored changes token (`getChanges`). Nothing changed → `Result.success()` at once, nothing
//   written. Health Connect missing, `READ_HEALTH_DATA_IN_BACKGROUND` not granted, or no read type
//   granted → also success at once, before anything is read.
// - New or edited records of the per-record types (steps, sleep, resting HR, workouts, weight) are
//   encoded exactly as `readDelta` encodes them and sealed with AES-256-GCM under a non-extractable
//   AndroidKeyStore key into one bounded file in `noBackupFilesDir` (never backed up or transferred,
//   never shared storage). The app takes them (`consumeBackgroundRecords`) on its next sync, where
//   TypeScript keeps only the ones its own catch-up window can no longer reach and seals them into
//   the encrypted outbox. Meals are not staged: they are summed per whole local day and re-read on
//   every foreground sync.
// - Full buffer: nothing is added and the token is not moved, so nothing is skipped; the next run
//   after the app has emptied it continues from the same place. Expired token (30 days): a new one,
//   and the foreground catch-up window covers what it can.
// - Never writes to Health Connect, never logs, never retries in a loop (every failure is a quiet
//   success; the next period tries again).

package companion.shims

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import androidx.health.connect.client.HealthConnectClient
import androidx.health.connect.client.changes.UpsertionChange
import androidx.health.connect.client.permission.HealthPermission
import androidx.health.connect.client.request.ChangesTokenRequest
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.NetworkType
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkInfo
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import java.io.File
import java.security.KeyStore
import java.util.concurrent.TimeUnit
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import org.json.JSONArray
import org.json.JSONObject

class HealthConnectBackgroundWorker(context: Context, params: WorkerParameters) : CoroutineWorker(context, params) {
    companion object {
        /** Unique work name. Generic: no brand. */
        const val WORK_NAME = "health_connect_background_read"
        const val REPEAT_HOURS = 4L
        const val FLEX_HOURS = 1L
        /** `getChanges` pages per run (Health Connect returns up to 1000 changes per page). */
        private const val MAX_PAGES = 5

        fun schedule(context: Context) {
            val constraints = Constraints.Builder()
                .setRequiredNetworkType(NetworkType.CONNECTED)
                .setRequiresBatteryNotLow(true)
                .build()
            val request = PeriodicWorkRequestBuilder<HealthConnectBackgroundWorker>(
                REPEAT_HOURS,
                TimeUnit.HOURS,
                FLEX_HOURS,
                TimeUnit.HOURS,
            )
                .setConstraints(constraints)
                .build()
            WorkManager.getInstance(context)
                .enqueueUniquePeriodicWork(WORK_NAME, ExistingPeriodicWorkPolicy.KEEP, request)
        }

        /** Cancels the work and deletes the staged records, the changes token and the buffer key. */
        fun cancel(context: Context) {
            WorkManager.getInstance(context).cancelUniqueWork(WORK_NAME)
            HealthConnectBackgroundStore.wipe(context)
        }

        /** Blocking: call off the main thread. */
        fun isScheduled(context: Context): Boolean =
            WorkManager.getInstance(context).getWorkInfosForUniqueWork(WORK_NAME).get().any {
                it.state == WorkInfo.State.ENQUEUED || it.state == WorkInfo.State.RUNNING || it.state == WorkInfo.State.BLOCKED
            }
    }

    override suspend fun doWork(): Result {
        val context = applicationContext
        if (HealthConnectClient.getSdkStatus(context) != HealthConnectClient.SDK_AVAILABLE) return Result.success()
        return try {
            val client = HealthConnectClient.getOrCreate(context)
            val granted = client.permissionController.getGrantedPermissions()
            if (HealthPermission.PERMISSION_READ_HEALTH_DATA_IN_BACKGROUND !in granted) return Result.success()
            val types = HealthConnectPlugin.STAGED_TYPES.filter { (_, type) -> HealthPermission.getReadPermission(type) in granted }
            if (types.isEmpty()) return Result.success()
            // A token covers a fixed set of types: a change in what is granted starts a new one.
            val scopeKey = types.keys.sorted().joinToString(",")
            val request = ChangesTokenRequest(recordTypes = types.values.toSet())
            val start = HealthConnectBackgroundStore.token(context, scopeKey)
            if (start == null) {
                // First run: the foreground catch-up already covers the past; watch from here on.
                HealthConnectBackgroundStore.saveToken(context, scopeKey, client.getChangesToken(request))
                return Result.success()
            }
            var token: String = start
            val staged = JSONArray()
            var pages = 0
            do {
                val response = client.getChanges(token)
                if (response.changesTokenExpired) {
                    HealthConnectBackgroundStore.saveToken(context, scopeKey, client.getChangesToken(request))
                    return Result.success()
                }
                for (change in response.changes) {
                    if (change !is UpsertionChange) continue
                    HealthConnectPlugin.encode(change.record)?.let { staged.put(it) }
                }
                token = response.nextChangesToken
                pages++
            } while (response.hasMore && pages < MAX_PAGES)
            if (staged.length() > 0 && !HealthConnectBackgroundStore.append(context, staged)) {
                // Full: the token stays where it was, so these changes are read again next time.
                return Result.success()
            }
            HealthConnectBackgroundStore.saveToken(context, scopeKey, token)
            Result.success()
        } catch (_: Exception) {
            Result.success()
        }
    }
}

/**
 * The staged records (sealed) and the changes token, in `noBackupFilesDir/health_background/`.
 * One lock for the worker and the plugin (same process). The token is an opaque Health Connect
 * position, not health data; the records file is AES-256-GCM under an AndroidKeyStore key.
 */
internal object HealthConnectBackgroundStore {
    /** Most records waiting at once, and most bytes of their JSON. */
    const val MAX_RECORDS = 2000
    const val MAX_JSON_BYTES = 1024 * 1024

    private const val DIR = "health_background"
    private const val RECORDS_FILE = "records.sealed"
    private const val TOKEN_FILE = "changes.token"
    private const val KEY_ALIAS = "health_background_buffer.v1"
    private const val TRANSFORMATION = "AES/GCM/NoPadding"
    private const val IV_BYTES = 12
    private const val TAG_BITS = 128
    private val AAD = "health_background.records.v1".toByteArray()

    private val lock = Any()

    private fun dir(context: Context): File = File(context.noBackupFilesDir, DIR).apply { mkdirs() }

    fun token(context: Context, scopeKey: String): String? {
        synchronized(lock) {
            val file = File(dir(context), TOKEN_FILE)
            if (!file.exists()) return null
            val stored = try {
                JSONObject(file.readText())
            } catch (_: Exception) {
                return null
            }
            if (stored.optString("scope") != scopeKey) return null
            return stored.optString("token").takeIf { it.isNotEmpty() }
        }
    }

    fun saveToken(context: Context, scopeKey: String, token: String) {
        val json = JSONObject().put("scope", scopeKey).put("token", token).toString().toByteArray()
        synchronized(lock) { writeAtomically(File(dir(context), TOKEN_FILE), json) }
    }

    /** Adds `records` unless that would pass a bound; `false` then, and nothing is written. */
    fun append(context: Context, records: JSONArray): Boolean {
        synchronized(lock) {
            val current = loadRecords(context)
            if (current.length() + records.length() > MAX_RECORDS) return false
            for (i in 0 until records.length()) current.put(records.get(i))
            val json = current.toString().toByteArray()
            if (json.size > MAX_JSON_BYTES) return false
            writeAtomically(File(dir(context), RECORDS_FILE), seal(json))
            return true
        }
    }

    /** Returns the staged records and deletes them. */
    fun take(context: Context): JSONArray {
        synchronized(lock) {
            val records = loadRecords(context)
            File(dir(context), RECORDS_FILE).delete()
            return records
        }
    }

    fun clearRecords(context: Context) {
        synchronized(lock) { File(dir(context), RECORDS_FILE).delete() }
    }

    /** Records, token and the buffer key: nothing staged can be opened afterwards. */
    fun wipe(context: Context) {
        synchronized(lock) {
            dir(context).listFiles()?.forEach { it.delete() }
            val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            if (store.containsAlias(KEY_ALIAS)) store.deleteEntry(KEY_ALIAS)
        }
    }

    private fun loadRecords(context: Context): JSONArray {
        val file = File(dir(context), RECORDS_FILE)
        if (!file.exists()) return JSONArray()
        return try {
            JSONArray(String(unseal(file.readBytes())))
        } catch (_: Exception) {
            // Sealed under a deleted key, or damaged (AEADBadTagException): unreadable, so gone.
            file.delete()
            JSONArray()
        }
    }

    private fun writeAtomically(target: File, bytes: ByteArray) {
        val tmp = File(target.parentFile, target.name + ".tmp")
        tmp.writeBytes(bytes)
        if (!tmp.renameTo(target)) {
            tmp.delete()
            throw IllegalStateException()
        }
    }

    private fun key(): SecretKey {
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (store.getKey(KEY_ALIAS, null) as? SecretKey)?.let { return it }
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        generator.init(
            KeyGenParameterSpec.Builder(KEY_ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setRandomizedEncryptionRequired(true)
                .setUserAuthenticationRequired(false)
                .build(),
        )
        return generator.generateKey()
    }

    /** `iv || ciphertext+tag`. The Keystore picks the IV. */
    private fun seal(plain: ByteArray): ByteArray {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, key())
        cipher.updateAAD(AAD)
        val iv = cipher.iv
        if (iv.size != IV_BYTES) throw IllegalStateException()
        return iv + cipher.doFinal(plain)
    }

    private fun unseal(sealed: ByteArray): ByteArray {
        if (sealed.size <= IV_BYTES) throw AEADBadTagException()
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(TAG_BITS, sealed, 0, IV_BYTES))
        cipher.updateAAD(AAD)
        return cipher.doFinal(sealed, IV_BYTES, sealed.size - IV_BYTES)
    }
}
